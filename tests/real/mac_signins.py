"""MAC-SIGN-INS: real SSH sign-ins on a Mac, read from the log of macOS.

Runs as root on a throwaway Mac with Remote Login on. Sign-ins come from other
addresses of the loopback network card. Everything is a dry run.
"""
import base64
import glob
import json
import os
import secrets
import subprocess
import tempfile
import time

from lib import Engine, check, run_row, sh, wait

ROW = "MAC-SIGN-INS " + sh("sw_vers", "-productVersion").stdout.strip()
SERVER, PERSON, GUESSER, CODES, STOPPED, FORGED = (f"203.0.113.{n}" for n in (1, 2, 3, 4, 5, 50))
USER, OTHER = "jtest", "jother"
PASSWORD = "Pw1-" + secrets.token_urlsafe(18)
GUESSES = 12  # the documented max_failures_per_minute is 10
WORK = tempfile.mkdtemp(prefix="mac-signins-")


def prepare():
    os.chmod(WORK, 0o755)
    for user in (USER, OTHER):
        sh("sysadminctl", "-addUser", user, "-fullName", user, "-password", PASSWORD)
    sh("dseditgroup", "-o", "edit", "-a", USER, "-t", "user", "com.apple.access_ssh", check_exit=False)
    for address in (SERVER, PERSON, GUESSER, CODES, STOPPED):
        sh("ifconfig", "lo0", "alias", address, "255.255.255.255")
    for extra in ("PerSourcePenalties no\n", ""):  # a new server would refuse repeated failures
        with open("/etc/ssh/sshd_config.d/000-trial.conf", "w") as f:
            f.write("PasswordAuthentication yes\nUsePAM yes\n" + extra)
        if sh("/usr/sbin/sshd", "-t", check_exit=False).returncode == 0:
            break
    with open(WORK + "/ask", "w") as f:
        f.write('#!/bin/sh\necho "$GUESS"\n')
    os.chmod(WORK + "/ask", 0o755)
    print(sh("ssh", "-V").stderr.strip(), flush=True)


def ssh(source, password, user=USER, way="password"):
    """One sign-in. True when the server let the person in."""
    env = dict(os.environ, GUESS=password, SSH_ASKPASS=WORK + "/ask", SSH_ASKPASS_REQUIRE="force")
    done = sh("ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=" + way,
              "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-b", source, f"{user}@{SERVER}", "true",
              check_exit=False, timeout=60, env=env)
    if done.returncode and "Permission denied" not in done.stderr:
        raise RuntimeError(f"no clear answer from sshd: {done.returncode} {done.stderr[-400:]}")
    return done.returncode == 0


def engine():
    return Engine({"auth_fortress": {}, "runtime_watcher": {"process_monitor": False, "realtime_enabled": False}}, folder=WORK,
                  extra={"collectors": {"enabled": True, "sources": [{"type": "macos_signins"}]},
                         "archive": {"enabled": True, "dir": WORK + "/archive", "compress": False}})


def events(address=None, kind=None):
    found = {}
    for path in glob.glob(WORK + "/archive/*"):
        with open(path, "rb") as f:
            for line in f:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                event = record.get("data") or {}
                if record.get("type") == "event" and str(event.get("source", "")).startswith("collector:"):
                    event["line"] = base64.b64decode(event.get("raw_data") or "").decode("utf-8", "replace")
                    found[event["id"]] = event
    return [e for e in found.values() if (address is None or e.get("source_ip") == address) and (kind is None or e["type"] == kind)]


def naming(run, text):
    return [a for a in run.alerts() if text in json.dumps(a)]


def main():
    prepare()
    run = engine()
    with run:
        time.sleep(6)
        answers = [ssh(PERSON, p) for p in ("wrong-1", PASSWORD, PASSWORD)]
        wait(lambda: len(events(PERSON)) >= 3, 30)
        time.sleep(3)
        seen = sorted((e["type"], e["details"].get("username")) for e in events(PERSON))
        check(f"{ROW} a person", answers == [False, True, True] and seen == [("auth_failure", USER), ("auth_success", USER), ("auth_success", USER)],
              f"one wrong and two right passwords: {answers}, events {seen}")
        loud = [a["title"] for a in run.alerts() if a["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
        check(f"{ROW} ordinary day", not loud, f"alerts after one typing mistake: {loud}")

        for address, user, way, each in ((GUESSER, USER, "password", 1), (CODES, "nobodyhere", "keyboard-interactive", 2)):
            answers = [ssh(address, f"wrong-{i}", user, way) for i in range(GUESSES)]
            wait(lambda: len(events(address, "auth_failure")) >= GUESSES * each, 40)
            time.sleep(3)
            bad = events(address, "auth_failure")
            # For a name that does not exist, sshd writes "Invalid user" and "Failed", on Linux too.
            check(f"{ROW} guesses by {way}", not any(answers) and len(bad) == GUESSES * each and {e["details"].get("username") for e in bad} == {user},
                  f"{GUESSES} wrong passwords for {user}: {len(bad)} events, names {({e['details'].get('username') for e in bad})}")
            wait(lambda: any("Brute Force" in a["title"] for a in naming(run, address)), 20)
            titles = sorted({a["title"] for a in naming(run, address)})
            check(f"{ROW} alert for {way}", any("Brute Force" in t for t in titles), f"alerts {titles}")
        held = [r for r in run.get("/api/v1/enforce/history?limit=1000").get("records") or [] if r.get("target") == GUESSER]
        # The guesser is an address of this Mac itself, which 1-SEC never blocks.
        check(f"{ROW} dry run", held and {r["status"] for r in held} <= {"DRY_RUN", "SKIPPED"}, f"nothing was carried out against {GUESSER}: {[(r['action'], r['status'], r.get('details')) for r in held]}")

        # A person without rights writes the same text into the log, also with a program of the same name.
        with open(WORK + "/say.c", "w") as f:
            f.write('#include <os/log.h>\n#include <syslog.h>\n#include <unistd.h>\nint main(int n, char **v) { openlog("sshd-session", LOG_PID, LOG_AUTH);\n'
                    'for (int i = 0; i < 12; i++) { os_log(OS_LOG_DEFAULT, "%{public}s", v[1]); syslog(LOG_NOTICE, "%s", v[1]); } sleep(2); return 0; }\n')
        sh("cc", "-o", WORK + "/sshd-session", WORK + "/say.c")
        os.chmod(WORK + "/sshd-session", 0o755)
        text = f"Failed password for root from {FORGED} port 4242 ssh2"
        sh("sudo", "-u", OTHER, WORK + "/sshd-session", text, cwd="/")
        for _ in range(12):
            sh("sudo", "-u", OTHER, "logger", "-t", "sshd", text, cwd="/")
        time.sleep(2)
        written = sh("log", "show", "--last", "1m", "--info", "--style", "ndjson", "--predicate", f'eventMessage == "{text}"').stdout.count(FORGED)
        before = len(events(PERSON))
        ssh(PERSON, PASSWORD)  # shows that the reader got this far
        reached = wait(lambda: len(events(PERSON)) > before, 30)
        check(f"{ROW} forged", written >= 24 and reached and not events(FORGED) and not naming(run, FORGED),
              f"{written} false records are in the log: {len(events(FORGED))} events, {len(naming(run, FORGED))} alerts")
        row = run.get("/api/v1/status")["file_source_coverage"]["rows"][0]
        check(f"{ROW} status", row.get("lines", 0) > 20 and row.get("reader_state") == "fresh", f"what the engine says about the source: {row}")
        total = len(events())

    for i in range(3):
        ssh(STOPPED, f"wrong-{i}")
    with run:
        wait(lambda: len(events(STOPPED)) >= 3, 40)
        time.sleep(6)
        check(f"{ROW} after a stop", len(events(STOPPED)) == 3 and len(events()) == total + 3,
              f"3 wrong passwords while stopped: {len(events(STOPPED))} events, {total} before and {len(events())} in all now")
    left = subprocess.run(["pgrep", "-lf", "/usr/bin/log stream"], capture_output=True, text=True).stdout
    check(f"{ROW} tidy", not left.strip(), f"log readers left after the stop: {left.strip() or 'none'}")


run_row("MAC-SIGN-INS", main)
