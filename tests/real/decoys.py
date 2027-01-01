"""Decoy accounts with real sign-ins: OpenSSH on Linux, the Security log on Windows.

python decoys.py linux: one engine follows /var/log/auth.log, one the journal.
python decoys.py windows: one engine has windows_signins, one windows_events.
Needs root or administrator rights on a CI runner, and ONESEC_BIN.
"""
import ctypes
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from lib import Engine, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test makes accounts and signs in with them. It runs only on a CI runner.")

ROW = "DECOYS"
DECOY, KEYED, LATER, GHOST, DENIED, ORDINARY = "payroll-old", "archive-old", "ledger-old", "fin-bot-2019", "vault-old", "osanna"
TRIED, USED = "decoy_account_tried", "decoy_account_used"
OFFICE = "198.51.100.5"
PLACES = [f"198.51.100.{n}" for n in range(20, 32)]


def decoys(engine, kind=None, text=""):
    return [a for a in engine.alerts("auth_fortress") if a["type"] in (TRIED, USED) and (kind is None or a["type"] == kind) and text in a["description"]]


def shown(alerts):
    return [(a["severity"], a["type"], a["description"][:150]) for a in alerts]


def each(engines, what, find, good, seconds=45):
    for name, engine in engines.items():
        wait(lambda: good(find(engine)), seconds, 1)
        time.sleep(1)
        hit = find(engine)
        check(f"{ROW} {name} {what}", good(hit), f"{len(hit)} alert(s) {shown(hit)[:3]}")


def one(severity, *texts):
    return lambda hit: len(hit) == 1 and hit[0]["severity"] == severity and all(t in hit[0]["description"] for t in texts)


def started(sources):
    engines = {}
    for name, source in sources.items():
        engine = Engine({"auth_fortress": {"decoy_accounts": [DECOY, KEYED, LATER, GHOST, DENIED]}, "identity_monitor": {}}, name=name,
                        extra={"collectors": {"enabled": True, "sources": [source]}})
        said = engine.validate()
        check(f"{ROW} {name} settings", said.returncode == 0 and "decoy" not in (said.stdout + said.stderr).lower(), f"config --validate exits {said.returncode}")
        engines[name] = engine
        engine.start()
    time.sleep(3)
    return engines


def linux():
    folder = tempfile.mkdtemp(prefix="decoys-")
    at = lambda name: os.path.join(folder, name)
    for address in [OFFICE] + PLACES:
        sh("ip", "addr", "add", address + "/32", "dev", "lo")
    with open("/etc/ssh/sshd_config.d/00-onesec-test.conf", "w") as f:
        f.write("PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nMaxStartups 100\nPerSourcePenalties no\nDenyUsers " + DENIED + "\n")
    os.makedirs("/run/sshd", exist_ok=True)
    if sh("sshd", "-t", check_exit=False).returncode:  # an OpenSSH before 9.8 has no penalties
        sh("sed", "-i", "/PerSourcePenalties/d", "/etc/ssh/sshd_config.d/00-onesec-test.conf")
        sh("sshd", "-t")
    sh("systemctl", "restart", "ssh")
    with open(at("ask"), "w") as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$LAB_SECRET"\n')
    os.chmod(at("ask"), 0o700)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", at("key"))

    def account(name):
        key = secrets.token_hex(12)
        sh("useradd", "-m", "-s", "/bin/bash", name)
        sh("chpasswd", input=f"{name}:{key}")
        return key

    def ssh(name, source, secret=None):
        how = ["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"] if secret else ["-o", "PreferredAuthentications=publickey", "-i", at("key"), "-o", "IdentitiesOnly=yes"]
        done = subprocess.run(["ssh", "-b", source, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "NumberOfPasswordPrompts=1", *how, f"{name}@{OFFICE}", "true"],
                              env=dict(os.environ, SSH_ASKPASS=at("ask"), SSH_ASKPASS_REQUIRE="force", LAB_SECRET=secret or ""), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        return done.returncode == 0

    keys = {name: account(name) for name in (DECOY, KEYED, DENIED, ORDINARY)}
    sh("install", "-d", "-m", "700", "-o", KEYED, f"/home/{KEYED}/.ssh")
    sh("install", "-m", "600", "-o", KEYED, at("key.pub"), f"/home/{KEYED}/.ssh/authorized_keys")
    sh("logger", "-p", "auth.info", "-t", "lab", "ready")
    engines = started({"auth log": {"type": "auth", "log_path": "/var/log/auth.log"}, "journal": {"type": "journald"}})
    try:
        # An ordinary day, and the administrator sets up one more decoy.
        accepted = [ssh(ORDINARY, OFFICE, "wrong"), ssh(ORDINARY, OFFICE, keys[ORDINARY]), ssh(DECOY.upper(), OFFICE, "wrong")]
        account(LATER)
        sh("usermod", "-c", "old ledger", LATER)
        sh("passwd", "-l", LATER)
        time.sleep(10)
        check(f"{ROW} ordinary setup", accepted == [False, True, False], f"wrong, right, and a name in capitals, which is another account on Linux: {accepted}")
        each(engines, "ordinary account", decoys, lambda hit: not hit, 1)

        accepted = [ssh(DECOY, PLACES[0], "wrong") for _ in range(3)]
        check(f"{ROW} wrong password setup", not any(accepted), str(accepted))
        each(engines, "three wrong passwords", lambda e: decoys(e, TRIED, f'"{DECOY}"'), one("HIGH", PLACES[0]))
        check(f"{ROW} right password setup", ssh(DECOY, PLACES[0], keys[DECOY]), "sshd let the decoy in")
        each(engines, "right password", lambda e: decoys(e, USED, f'"{DECOY}"'), one("CRITICAL", PLACES[0]))
        check(f"{ROW} key setup", ssh(KEYED, PLACES[1]), "sshd let the decoy in with a key")
        each(engines, "right key", lambda e: decoys(e, USED, f'"{KEYED}"'), one("CRITICAL", PLACES[1]))
        each(engines, "no try told for a key that worked", lambda e: decoys(e, TRIED, f'"{KEYED}"'), lambda hit: not hit, 1)
        ssh(GHOST, PLACES[2], "wrong")
        each(engines, "name that never existed", lambda e: decoys(e, TRIED, f'"{GHOST}"'), one("HIGH", PLACES[2]))
        ssh(DENIED, PLACES[3])
        each(engines, "account that sshd refuses, without a password", lambda e: decoys(e, TRIED, f'"{DENIED}"'), one("HIGH", PLACES[3]))
        for place in PLACES[1:12]:
            ssh(DECOY, place, "wrong")
        time.sleep(5)
        # One address was there before. The first five and the tenth are told.
        each(engines, "twelve addresses", lambda e: decoys(e, TRIED, f'"{DECOY}"'), lambda hit: len(hit) == 6)
        each(engines, "account that was only set up", lambda e: decoys(e, None, LATER), lambda hit: not hit, 1)
        for name, engine in engines.items():
            check(f"{ROW} {name} no password in an alert", not any(key in str(engine.alerts()) for key in keys.values()), "searched in all alerts")
    finally:
        for engine in engines.values():
            engine.stop()
    bad = Engine({"auth_fortress": {"decoy_accounts": ["root", "backup"]}}, name="guessed").validate()
    check(f"{ROW} names that bots try", "bots try all day" in bad.stdout + bad.stderr, (bad.stdout + bad.stderr).strip()[-300:])


def windows():
    def run(*args, ok=False):  # without a keyboard, "net" cannot wait for an answer
        return sh(*args, check_exit=ok, stdin=subprocess.DEVNULL, timeout=90)

    def ps(script, ok=True):
        return run("powershell", "-NoProfile", "-NonInteractive", "-Command", script, ok=ok).stdout
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect(("192.0.2.1", 9))  # no packet is sent
    here = probe.getsockname()[0]
    ps("auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null")
    keys = {name: "Aa1!" + secrets.token_hex(5) for name in (DECOY, KEYED, LATER, ORDINARY)}
    for name, key in keys.items():
        run("net", "user", name, key, "/add", ok=True)
    run("net", "user", LATER, "/active:no", ok=True)

    def share(name, secret):
        """A network sign-in over SMB."""
        ok = run("net", "use", f"\\\\{here}\\IPC$", secret, "/user:" + name).returncode == 0
        run("net", "use", f"\\\\{here}\\IPC$", "/delete", "/y")
        return ok

    def screen(name, secret):
        """A sign-in at this computer, as its sign-in screen asks for one."""
        token = ctypes.c_void_p()
        ok = ctypes.windll.advapi32.LogonUserW(name, ".", secret, 2, 0, ctypes.byref(token))
        if ok:
            ctypes.windll.kernel32.CloseHandle(token)
        return bool(ok)

    engines = started({"windows_signins": {"type": "windows_signins"}, "windows_events": {"type": "windows_events", "groups": ["signins", "accounts"]}})
    try:
        accepted = [share(ORDINARY, "wrong"), share(ORDINARY, keys[ORDINARY]), screen(ORDINARY, keys[ORDINARY])]
        check(f"{ROW} ordinary setup", accepted == [False, True, True], str(accepted))
        time.sleep(10)
        each(engines, "ordinary account", decoys, lambda hit: not hit, 1)
        check(f"{ROW} wrong password setup", not share(DECOY.upper(), "wrong") and not share(DECOY, "wrong2"), "Windows refused both")
        each(engines, "wrong password, name in capitals", lambda e: decoys(e, TRIED, DECOY.upper()), one("HIGH", here))
        check(f"{ROW} right password setup", share(DECOY, keys[DECOY]), "Windows let the decoy in")
        each(engines, "right password", lambda e: decoys(e, USED, DECOY), one("CRITICAL", here))
        check(f"{ROW} at the screen setup", screen(KEYED, keys[KEYED]), "Windows let the decoy in")
        each(engines, "at the screen", lambda e: decoys(e, USED, KEYED), one("CRITICAL"))
        check(f"{ROW} account that is off setup", not share(LATER, keys[LATER]), "Windows refused it")
        each(engines, "account that is off", lambda e: decoys(e, TRIED, LATER), one("HIGH", here))
        share(GHOST, "wrong")
        each(engines, "name that never existed", lambda e: decoys(e, TRIED, GHOST), one("HIGH", here))
    finally:
        print(ps("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 400 | Where-Object { $_.Message -match '-old|fin-bot' } | "
                 "ForEach-Object { \"$($_.Id) \" + (($_.Properties | Select-Object -First 20 | ForEach-Object { $_.Value }) -join '|') } | Select-Object -First 12", ok=False), flush=True)
        for engine in engines.values():
            engine.stop()


run_row(ROW, {"linux": linux, "windows": windows}[sys.argv[1]])
