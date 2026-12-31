"""Install, upgrade from the published v0.7.1, return to it, and remove.

Usage (as root, on a CI runner): install.py ./1sec-new

./1sec-new is this branch built with -X main.version=0.7.2. v0.7.1 comes from
the published release through install.sh, which checks its signature with
cosign. An unpublished build has no signature, so on Linux the upgrade runs
exactly what install.sh runs after that check.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from lib import EXE, Engine, api, check, finish, folder, get, new_key, note, part, rc, send, sh, wait_for

NEW, OLD = "0.7.2", "0.7.1"
LINUX = sys.platform == "linux"
REPO = Path(__file__).resolve().parents[3]
INSTALLED = Path("/usr/local/bin/1sec")
RECEIPTS = Path("/usr/local/bin/.1sec-managed-install-v1")
UNIT, KEPT = Path("/etc/systemd/system/1sec.service"), Path("/root/1sec.service.kept")
CONFIG = Path("/etc/1sec/config.yaml")
KEY = new_key()
COSIGN = {  # sigstore/cosign v2.6.5 release files
    ("Linux", "x86_64"): ("linux-amd64", "c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644"),
    ("Linux", "aarch64"): ("linux-arm64", "426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7"),
    ("Darwin", "arm64"): ("darwin-arm64", "4d41cc18f0563907c0c785b51db76e1d1af10db4422b605ba876b1758e1771ab"),
}
PROGRAMS = Path("/opt/rt-programs")


def cosign():
    name, digest = COSIGN[(platform.system(), platform.machine())]
    url = f"https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-{name}"
    with urllib.request.urlopen(url, timeout=120) as answer:
        data = answer.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise RuntimeError(f"cosign-{name} does not have the pinned SHA-256")
    place = folder("cosign")
    (place / "cosign").write_bytes(data)
    os.chmod(place / "cosign", 0o755)
    os.environ["PATH"] = f"{place}:{os.environ['PATH']}"


def installer(*args):
    """The documented installer, from this branch. It downloads and verifies a published release."""
    return sh("sh", REPO / "install.sh", *args, ok=False, timeout=240, cwd=folder("installer"))


def said(done, lines=4):
    return " | ".join((done.stdout + done.stderr).strip().splitlines()[-lines:])


def version(program=INSTALLED):
    if not Path(program).exists():
        return "not installed"
    done = sh(program, "--version", ok=False)
    return done.stdout.strip().split("\n")[0] if done.returncode == 0 else f"exit {done.returncode}"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).exists() else None


def system_state():
    """Accounts, services and firewall rules of this computer."""
    if LINUX:
        rules = [l for l in sh("iptables-save").stdout.splitlines() if l.startswith("-")]
        units = sorted(str(p) for base in ("/etc/systemd", "/usr/lib/systemd", "/usr/local/lib/systemd")
                       for p in Path(base).rglob("*1sec*"))
        users = sorted(l.split(":")[0] for l in Path("/etc/passwd").read_text().splitlines())
    else:
        rules = sh("pfctl", "-sr", ok=False).stdout.splitlines()
        units = sorted(str(p) for base in ("/Library/LaunchDaemons", "/Library/LaunchAgents")
                       for p in Path(base).glob("*1sec*"))
        users = sorted(sh("dscl", ".", "-list", "/Users").stdout.split())
    return {"users": users, "services": units, "firewall rules": rules}


def changed(before, after):
    return {k: sorted(set(after[k]) ^ set(before[k])) for k in before if set(after[k]) != set(before[k])}


# --- data that must survive an upgrade -------------------------------------

def attack(n):
    send(KEY, "http_request", "request", {"path": f"/item/{n}", "method": "GET",
         "body": f"{n}' UNION SELECT username, password FROM users--"}, source_ip=f"45.10.0.{n}")


def alerts():
    return api("GET", "/api/v1/alerts?limit=1000", KEY)[1]["alerts"]


def by_address():
    return {(a.get("metadata") or {}).get("source_ip"): a for a in alerts()}


def client(*args):
    return sh(INSTALLED, *args, env=dict(os.environ, ONESEC_API_KEY=KEY), cwd="/")


def make_data():
    for n in (1, 2, 3):
        attack(n)
    wait_for(lambda: all(f"45.10.0.{n}" in by_address() for n in (1, 2, 3)), 30)
    client("alerts", "false-positive", by_address()["45.10.0.1"]["id"], "--note", "rt nightly backup")
    return {a: by_address()[f"45.10.0.{n}"]["id"] for n, a in ((1, "reviewed"), (2, "second"), (3, "third"))}


def data_kept(row, ids, when, settings_file):
    found = {a["id"]: a["status"] for a in alerts()}
    reviews = client("alerts", "reviews").stdout
    check(row, all(i in found for i in ids.values()) and found.get(ids["reviewed"]) == "FALSE_POSITIVE"
          and "rt nightly backup" in reviews and digest(CONFIG if LINUX else settings_file[0]) == settings_file[1],
          f"{when}: {sum(i in found for i in ids.values())} of 3 alerts, reviewed one is {found.get(ids['reviewed'])}, "
          f"review note kept={'rt nightly backup' in reviews}, settings unchanged="
          f"{digest(CONFIG if LINUX else settings_file[0]) == settings_file[1]}")


def settings():
    return f"""server:
  host: "127.0.0.1"
  port: 1780
  api_keys: ["{KEY}"]
bus:
  data_dir: "./data/nats"
alerts:
  review_dir: "./data/reviews"
"""


# --- Linux: managed installation and systemd service -------------------------

def systemctl(*args, ok=True):
    done = sh("systemctl", *args, ok=False)
    if ok and done.returncode:
        log = sh("journalctl", "-u", "1sec", "-n", "8", "--no-pager", "-o", "cat", ok=False).stdout
        raise RuntimeError(f"systemctl {' '.join(args)}: {said(done)}; journal: {' | '.join(log.split(chr(10)))}")
    return done


def active():
    return systemctl("is-active", "1sec", ok=False).stdout.strip()


def status_version():
    answer = wait_for(lambda: api("GET", "/api/v1/status", KEY), 60)
    return answer[1].get("version") if answer and answer[0] == 200 else None


def service_up():
    systemctl("start", "1sec")
    return status_version()


def unit_aside():
    systemctl("stop", "1sec")
    shutil.move(UNIT, KEPT)
    systemctl("daemon-reload")


def unit_back():
    shutil.move(KEPT, UNIT)
    systemctl("daemon-reload")


def linux():
    before = system_state()
    with part("Q7 Linux install v0.7.1"):
        done = installer("--version", "v" + OLD)
        mode = INSTALLED.parent.stat().st_mode & 0o777
        if done.returncode and mode & 0o022:
            # Runner images leave this folder writable for everybody. The installer refuses and says what to do.
            note(f"/usr/local/bin has mode {mode:o} on this runner; installer exit {done.returncode}: {said(done, 3)}")
            check("Q7 refuses a folder others can write", "chmod go-w" in done.stdout + done.stderr
                  and not INSTALLED.exists(), "nothing installed, and the message gives the command")
            os.chmod(INSTALLED.parent, mode & ~0o022)
            done = installer("--version", "v" + OLD)
        check("Q7 install", done.returncode == 0 and OLD in version() and (RECEIPTS / "receipt.json").exists(),
              f"install.sh exit {done.returncode}: {said(done, 3)}; {version()}; receipt="
              f"{(RECEIPTS / 'receipt.json').exists()}")
        preview = sh(INSTALLED, "uninstall", ok=False)
        check("Q7 managed", preview.returncode == 0 and "Preview: would remove managed" in preview.stdout,
              f"1sec uninstall preview: {said(preview, 3)}")
        added = changed(before, system_state())
        check("Q7 installer adds only the program", not added, f"new accounts, services or firewall rules: {added}")

    ids, config = {}, None
    with part("Q7 Linux service"):
        # The shipped unit, with the account it names (docs/openrouter-systemd.md), rules only.
        sh("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "onesec")
        sh("install", "-d", "-m", "0755", CONFIG.parent)
        CONFIG.write_text(settings())
        sh("chown", "onesec:onesec", CONFIG)
        os.chmod(CONFIG, 0o600)
        config = (CONFIG, digest(CONFIG))
        shutil.copy(REPO / "packaging/systemd/1sec.service", UNIT)
        verify = sh("systemd-analyze", "verify", UNIT, ok=False)
        systemctl("daemon-reload")
        systemctl("enable", "--now", "1sec")
        running = status_version()
        pid = systemctl("show", "-p", "MainPID", "--value", "1sec").stdout.strip()
        owner = sh("ps", "-o", "user=", "-p", pid, ok=False).stdout.strip()
        check("Q7 service starts", running == OLD and active() == "active" and owner == "onesec",
              f"verify exit {verify.returncode}; {active()}, user {owner}, API version {running}")
        ids = make_data()

    with part("Q7 service start at boot"):
        # A runner cannot reboot. Stop the service, then ask for the boot target again.
        enabled = systemctl("is-enabled", "1sec").stdout.strip()
        systemctl("stop", "1sec")
        stopped = active()
        systemctl("start", "multi-user.target")
        started = wait_for(lambda: active() == "active", 30)
        check("Q7 boot", enabled == "enabled" and stopped == "inactive" and started and status_version(),
              f"{enabled}; stopped: {stopped}; after starting multi-user.target: {active()}")
        systemctl("kill", "-s", "KILL", "1sec")
        time.sleep(15)
        check("Q7 service after a crash", active() == "active", f"15 s after kill -9 it is '{active()}'")
        systemctl("reset-failed", "1sec", ok=False)
        service_up()

    with part("Q7 upgrade to this build"):
        old_digest = digest(INSTALLED)
        systemctl("stop", "1sec")
        refused = sh(EXE, "__managed-install-v1", "system", "--upgrade", "v" + NEW, ok=False)
        check("Q7 upgrade with the unit refused safely",
              refused.returncode != 0 and digest(INSTALLED) == old_digest,
              f"service stopped, 1sec.service present: exit {refused.returncode}: {said(refused, 2)}; program unchanged="
              f"{digest(INSTALLED) == old_digest}")
        systemctl("start", "1sec")
        unit_aside()
        running = Engine("running", settings(), exe=INSTALLED).start()
        busy = sh(EXE, "__managed-install-v1", "system", "--upgrade", "v" + NEW, ok=False)
        check("Q7 upgrade while running refused", busy.returncode != 0 and digest(INSTALLED) == old_digest,
              f"engine running: exit {busy.returncode}: {said(busy, 2)}")
        running.stop()
        done = sh(EXE, "__managed-install-v1", "system", "--upgrade", "v" + NEW, ok=False)
        unit_back()
        now = service_up()
        receipt = (RECEIPTS / "receipt.json").read_text()
        check("Q7 upgrade", done.returncode == 0 and NEW in version() and now == NEW and NEW in receipt
              and active() == "active",
              f"exit {done.returncode}: {said(done, 2)}; {version()}; service version {now}, {active()}")
        data_kept("Q7 data after upgrade", ids, "after the upgrade", config)
        attack(4)
        check("Q7 works after upgrade", wait_for(lambda: "45.10.0.4" in by_address(), 30), "a new attack raises an alert")

    with part("M14 under the Linux service"):  # here the service runs this build
        PROGRAMS.mkdir(exist_ok=True)
        shutil.copy(REPO / "tests/real/server/sleeper.go.txt", PROGRAMS / "main.go")
        sh("go", "build", "-o", PROGRAMS / "xmrig", PROGRAMS / "main.go", timeout=300, cwd=PROGRAMS)
        time.sleep(5)
        process = subprocess.Popen([str(PROGRAMS / "xmrig")])
        found = wait_for(lambda: [a for a in alerts() if a["module"] == "runtime_watcher" and str(process.pid) in
                                  (str(a["metadata"].get("process_id")), str(a["metadata"].get("reported_process_id")))], 40)
        check("M14 service", found and process.poll() is None,
              f"service (user onesec) on a program started by root, pid {process.pid}: "
              f"{[(a['severity'], a['title'], a['metadata'].get('runtime_event_source')) for a in found or []]}")
        if not found:
            modules = api("GET", "/api/v1/modules", KEY)[1]["modules"]
            evidence = [m.get("evidence", {}).get("process_monitor") for m in modules if m["name"] == "runtime_watcher"]
            note(f"the service says about its process monitor: {evidence}")
            note("its runtime_watcher alerts: " + str(sorted({a["title"] for a in alerts() if a["module"] == "runtime_watcher"})))
        process.kill()

    with part("Q7 return to v0.7.1"):
        unit_aside()
        done = installer("--upgrade", "--version", "v" + OLD)
        unit_back()
        now = service_up()
        check("Q7 return", done.returncode == 0 and OLD in version() and now == OLD and active() == "active",
              f"install.sh --upgrade --version v{OLD} exit {done.returncode}: {said(done, 3)}; service version {now}")
        data_kept("Q7 data after return", ids, "back on v0.7.1", config)
        check("Q7 data made after upgrade", "45.10.0.4" in by_address(), "the alert raised by this build is still listed")

    with part("Q7 removal"):
        systemctl("stop", "1sec")
        refused = sh(INSTALLED, "uninstall", "--apply", "--confirm", ok=False)
        check("Q7 removal with the unit refused safely", refused.returncode != 0 and INSTALLED.exists(),
              f"exit {refused.returncode}: {said(refused, 2)}")
        # What the administrator added, the administrator removes.
        systemctl("disable", "--now", "1sec")
        UNIT.unlink()
        systemctl("daemon-reload")
        done = sh(INSTALLED, "uninstall", "--apply", "--confirm", ok=False)
        sh("userdel", "onesec")
        left = changed(before, system_state())
        gone = not INSTALLED.exists() and not (RECEIPTS / "receipt.json").exists()
        unit_state = systemctl("is-enabled", "1sec", ok=False)
        check("Q7 removal", done.returncode == 0 and gone and not left and get("/live") is None
              and rc("pgrep", "-x", "1sec") == 1 and unit_state.returncode != 0,
              f"exit {done.returncode}: {said(done, 3)}; program and receipt gone={gone}; left behind: {left or 'nothing'}")
        note(f"kept as documented: {CONFIG} exists={CONFIG.exists()}, /var/lib/1sec exists={Path('/var/lib/1sec').exists()}")

    with part("Q7 removal with a timed block active"):
        done = installer("--version", "v" + OLD)
        sh(EXE, "--version")
        work = folder("block")
        block = f"""bus:
  data_dir: "./data/nats"
enforcement:
  enabled: true
  dry_run: false
  preset: safe
"""
        engine = Engine("blocking", block, env={"ONESEC_API_KEY": KEY}, exe=EXE, home=work).start()
        for _ in range(15):
            send(KEY, "auth_failure", "wrong password", {"username": "rtguess", "method": "password"},
                 source_ip="203.0.113.77")
        rule = lambda: rc("iptables", "-w", "-C", "INPUT", "-s", "203.0.113.77", "-j", "DROP") == 0
        placed = wait_for(rule, 30)
        undo = engine.cli("enforce", "undo", "203.0.113.77", ok=False)
        check("Q7 documented cleanup of blocks", placed and undo.returncode == 0 and not rule(),
              f"block placed={bool(placed)}; '1sec enforce undo' before removal exit {undo.returncode}, rule left={rule()}")
        for _ in range(15):
            send(KEY, "auth_failure", "wrong password", {"username": "rtguess", "method": "password"},
                 source_ip="203.0.113.78")
        rule = lambda: rc("iptables", "-w", "-C", "INPUT", "-s", "203.0.113.78", "-j", "DROP") == 0
        placed = wait_for(rule, 30)
        engine.stop()
        sh(INSTALLED, "uninstall", "--apply", "--confirm", ok=False)
        note(f"removed without undo first: program gone={not INSTALLED.exists()}, one-hour block of 203.0.113.78 "
             f"placed={bool(placed)}, rule still in the firewall={rule()} (nothing is left that would end it)")
        for chain in ("INPUT", "FORWARD"):
            rc("iptables", "-w", "-D", chain, "-s", "203.0.113.78", "-j", "DROP")


# --- macOS: installer copy, no managed installation, no documented service --

def mac():
    before = system_state()
    work = folder("mac")
    ids = {}
    with part("Q7 macOS install v0.7.1"):
        done = installer("--version", "v" + OLD)
        check("Q7 install", done.returncode == 0 and OLD in version(),
              f"install.sh exit {done.returncode}: {said(done, 3)}; {version()}")
        added = changed(before, system_state())
        check("Q7 installer adds only the program", not added, f"new accounts, services or firewall rules: {added}")
    engine = Engine("mac", settings(), exe=INSTALLED, home=work)
    config = (work / "1sec.yaml", digest(work / "1sec.yaml"))
    with part("Q7 macOS data on v0.7.1"):
        engine.start()
        ids = make_data()
    with part("Q7 macOS replace with this build"):
        # There is no managed installation on macOS; this is a plain replacement of the program.
        sh("install", "-m", "0755", EXE, INSTALLED)
        engine.start()
        check("Q7 upgrade", NEW in version() and status_version() == NEW, f"{version()}; API version {status_version()}")
        data_kept("Q7 data after upgrade", ids, "after the upgrade", config)
        attack(4)
        check("Q7 works after upgrade", wait_for(lambda: "45.10.0.4" in by_address(), 30), "a new attack raises an alert")
    with part("Q7 macOS return to v0.7.1"):
        done = installer("--version", "v" + OLD)
        engine.start()
        check("Q7 return", done.returncode == 0 and OLD in version() and status_version() == OLD,
              f"install.sh --version v{OLD} exit {done.returncode}: {said(done, 3)}; {version()}")
        data_kept("Q7 data after return", ids, "back on v0.7.1", config)
        check("Q7 data made after upgrade", "45.10.0.4" in by_address(), "the alert raised by this build is still listed")
    with part("Q7 macOS removal"):
        preview = sh(INSTALLED, "uninstall", ok=False)
        note(f"1sec uninstall on macOS: {said(preview, 3)}")
        INSTALLED.unlink()
        left = changed(before, system_state())
        check("Q7 removal", not left and get("/live") is None and rc("pgrep", "-x", "1sec") == 1,
              f"after removing the program file: left behind: {left or 'nothing'}")


def main():
    with part("Q7 setup"):
        cosign()
        note(f"{platform.system()} {platform.machine()} {platform.release()}; new build {version(EXE)}; "
             f"{sh('cosign', 'version', ok=False).stdout.split('GitVersion:')[-1].split()[0]}")
        check("Q7 clean runner", not INSTALLED.exists() and NEW in version(EXE),
              f"no 1sec installed before; the new build says {version(EXE)}")
    linux() if LINUX else mac()
    finish()


if __name__ == "__main__":
    main()
