"""disable_user against real Linux accounts and a real sshd on 127.0.0.1.

Usage (as root, on a CI runner): accounts_linux.py ./1sec

The alert is real: an application reports an OAuth grant with many scopes, the
engine's AI containment check (token_vault) names the account in its alert, and
the response disables that account.
"""
import os
import subprocess
import time
from pathlib import Path

from lib import Engine, api, check, finish, folder, new_key, note, part, rc, send, sh, start_sshd, wait_for

KEY = new_key()
BASE = folder("sshd")
PASSWORD = "Right-Pass-" + os.urandom(6).hex()


def account(name, expiry=None, locked=False):
    sh("useradd", "-m", "-s", "/bin/bash", name)
    sh("chpasswd", input=f"{name}:{PASSWORD}\n")
    ssh = Path(f"/home/{name}/.ssh")
    ssh.mkdir(mode=0o700)
    (ssh / "authorized_keys").write_text((BASE / "userkey.pub").read_text(), "utf-8")
    sh("chown", "-R", f"{name}:{name}", ssh)
    if expiry:
        sh("usermod", "-e", expiry, name)
    if locked:
        sh("usermod", "-L", name)


def sshd():
    for key in ("hostkey", "userkey"):
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", BASE / key)
    (BASE / "sshd_config").write_text(
        f"Port 2222\nListenAddress 127.0.0.1\nHostKey {BASE}/hostkey\nPidFile {BASE}/sshd.pid\n"
        "PasswordAuthentication yes\nPubkeyAuthentication yes\nUsePAM yes\nMaxStartups 50:30:100\n", "utf-8")
    start_sshd(BASE / "sshd_config")
    (BASE / "askpass").write_text(f"#!/bin/sh\necho '{PASSWORD}'\n", "utf-8")
    (BASE / "askpass").chmod(0o700)


def sign_in(name, how):
    """True when a real ssh sign-in works."""
    command = ["ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
               "-o", "ConnectTimeout=5", "-o", "IdentitiesOnly=yes", "-o", "NumberOfPasswordPrompts=1"]
    env = dict(os.environ, SSH_ASKPASS=str(BASE / "askpass"), SSH_ASKPASS_REQUIRE="force")
    env.pop("SSH_AUTH_SOCK", None)
    if how == "key":
        command += ["-i", BASE / "userkey", "-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes"]
    else:
        command += ["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"]
    done = subprocess.run([*map(str, command), f"{name}@127.0.0.1", "id", "-un"], env=env, capture_output=True,
                          text=True, stdin=subprocess.DEVNULL, start_new_session=True, timeout=60)
    return done.returncode == 0 and done.stdout.strip() == name


def signs_in(name):
    return {"password": sign_in(name, "password"), "key": sign_in(name, "key")}


def shadow(name):
    fields = next(l for l in Path("/etc/shadow").read_text().splitlines() if l.startswith(name + ":")).split(":")
    return {"password_locked": fields[1].startswith("!"), "expiry": fields[7]}


def settings(dry_run=False, approval=False):
    gate = "  approval_gate:\n    enabled: true\n    require_approval: [disable_user]\n    ttl: 10m\n" if approval else ""
    return f"""bus:
  data_dir: "./data/nats"
token_vault:
  enabled: true
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: safe
{gate}  policies:
    ai_containment:
      enabled: true
      min_severity: MEDIUM
      cooldown_seconds: 1
      max_actions_per_min: 30
      actions:
        - action: disable_user
          min_severity: MEDIUM
"""


def report_grant(name):
    send(KEY, "oauth_grant", "OAuth consent granted to an app",
         {"app_id": "rt-app", "username": name, "scopes": " ".join(f"scope{i}" for i in range(12))})


def records(engine, name, status):
    return [r for r in engine.history() if r["action"] == "disable_user" and r["target"] == name and r["status"] == status]


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def undo(record):
    return api("POST", f"/api/v1/enforce/rollback/{record['id']}", KEY)


def main():
    with part("USER setup"):
        sshd()
        account("rtuser")
        account("rtdated", expiry="2035-01-01")
        account("rtlocked", locked=True)
        before = signs_in("rtuser")
        note(sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME; ssh -V 2>&1").stdout.replace("\n", "; "))
        check("USER before", all(before.values()), f"rtuser signs in to the real sshd: {before}")

    with part("USER dry_run"):
        engine = engine_for("dry-run", dry_run=True)
        old = shadow("rtuser")
        report_grant("rtuser")
        shown = wait_for(lambda: records(engine, "rtuser", "DRY_RUN"), 20)
        now = signs_in("rtuser")
        check("USER dry_run", shown and shadow("rtuser") == old and all(now.values()),
              f"DRY_RUN records={len(shown or [])}, shadow unchanged={shadow('rtuser') == old}, sign-in {now}")

    with part("USER disable"):
        engine = engine_for("disable")
        report_grant("rtuser")
        done = wait_for(lambda: records(engine, "rtuser", "SUCCESS"), 20)
        now = signs_in("rtuser")
        check("USER disable", done and not any(now.values()),
              f"after disable_user: sign-in {now}, shadow {shadow('rtuser')}, "
              f"record {done[0]['details'] if done else [(r['status'], r.get('error'), r['details']) for r in engine.history()]}")
        status, answer = undo(done[0])
        back = signs_in("rtuser")
        check("USER undo", status == 202 and all(back.values()),
              f"rollback HTTP {status} {answer.get('rollback') if isinstance(answer, dict) else answer}: "
              f"sign-in {back}, shadow {shadow('rtuser')}")

        report_grant("rtdated")
        dated = wait_for(lambda: records(engine, "rtdated", "SUCCESS"), 20)
        now = signs_in("rtdated")
        check("USER own expiry date", dated and not now["password"] and now["key"]
              and "SSH keys can still work" in dated[0]["details"],
              f"account with its own expiry date: sign-in {now}, record says: {dated[0]['details'] if dated else None}")
        undo(dated[0])
        check("USER own expiry undo", all(signs_in("rtdated").values()) and shadow("rtdated")["expiry"] != "",
              f"after undo: sign-in {signs_in('rtdated')}, the owner's expiry date is kept: {shadow('rtdated')}")

        old, first = shadow("rtlocked"), signs_in("rtlocked")
        note(f"rtlocked (password locked by its owner) signs in before: {first}")
        report_grant("rtlocked")
        locked = wait_for(lambda: records(engine, "rtlocked", "SUCCESS"), 20)
        now = signs_in("rtlocked")
        check("USER locked before", locked and not any(now.values()), f"password was locked before: sign-in {now}")
        status, answer = undo(locked[0])
        now = signs_in("rtlocked")
        check("USER locked stays locked", shadow("rtlocked") == old and now == first,
              f"undo HTTP {status} leaves the owner's password lock: sign-in {now} (before {first}), "
              f"shadow {shadow('rtlocked')} was {old}")

    with part("USER approval"):
        engine = engine_for("approval", approval=True)
        report_grant("rtuser")
        held = wait_for(lambda: [r for r in records(engine, "rtuser", "SKIPPED") if "held for approval" in r["details"]], 20)
        waiting = signs_in("rtuser")
        check("USER held for approval", held and all(waiting.values()), f"before approval: sign-in {waiting}, record "
              f"{held[0]['details'] if held else engine.history()}")
        approval = held[0]["details"].split(": ", 1)[1]
        said = engine.cli("enforce", "approvals", "approve", approval, ok=False)
        done = wait_for(lambda: records(engine, "rtuser", "SUCCESS"), 20)
        now = signs_in("rtuser")
        check("USER approved", done and not any(now.values()),
              f"approvals approve exit {said.returncode}: sign-in {now} ({(said.stdout + said.stderr).strip()[:150]})")
        if done:
            undo(done[0])
        check("USER approval undo", all(signs_in("rtuser").values()), f"after undo: {signs_in('rtuser')}")

    # What a sign-in attack does with disable_user. README: most built-in alerts name no account.
    with part("USER sign-in attack"):
        text = settings().replace("""  policies:\n""", """  policies:
    auth_fortress:
      enabled: true
      min_severity: HIGH
      cooldown_seconds: 1
      max_actions_per_min: 10
      actions:
        - action: disable_user
          min_severity: HIGH
""")
        engine = Engine("attack", text, env={"ONESEC_API_KEY": KEY}).start()
        for _ in range(15):
            send(KEY, "auth_failure", "wrong password", {"username": "rtuser", "method": "password"},
                 source_ip="203.0.113.9")
        tried = wait_for(lambda: [r for r in engine.history() if r["action"] == "disable_user"], 30) or []
        note(f"brute force on rtuser with disable_user on auth_fortress: records "
             f"{sorted({(r['status'], r.get('error') or r['details']) for r in tried})[:3]}, sign-in {signs_in('rtuser')}")

    finish()


if __name__ == "__main__":
    main()
