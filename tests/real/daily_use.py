"""Daily use: keep a false alarm quiet, search the past, notice a log that stops.

Run as root on a throwaway Linux machine. Wrong passwords reach a real sshd from
two addresses. The webhook receiver has an address from a documentation range,
because the engine refuses receivers on this computer and in private networks.
No account or outside service is used.
"""
import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time

from lib import BIN, Engine, check, free_port, run_row, sh, wait

ROW = "daily use"
USER = "onesecdaily"
KNOWN, STRANGER, HOOK = "198.51.100.11", "198.51.100.12", "203.0.113.50"
AUTH, APP = "/var/log/auth.log", "/var/log/onesec-app.log"
SSHD = "/etc/ssh/sshd_config.d/00-onesec-daily.conf"
GUESSING = "Brute Force Attack Detected"
alive_calls = []


class Alive(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        alive_calls.append((self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def setup():
    sh("bash", "-c", "command -v rsyslogd || (apt-get update && apt-get install -y rsyslog)")
    sh("bash", "-c", f"id {USER} || useradd -m -s /bin/bash {USER}; echo '{USER}:{os.urandom(12).hex()}' | chpasswd")
    for address in (KNOWN, STRANGER, HOOK):
        sh("ip", "addr", "add", address + "/32", "dev", "lo", check_exit=False)
    with open("/tmp/daily-askpass", "w") as f:
        f.write("#!/bin/sh\necho wrong-password\n")
    os.chmod("/tmp/daily-askpass", 0o755)
    with open(SSHD, "w") as f:
        f.write("PasswordAuthentication yes\nUsePAM yes\nMaxStartups 100\n")
    sh("systemctl", "restart", "ssh")
    sh("systemctl", "restart", "rsyslog")
    sh("logger", "-p", "auth.info", "-t", "onesec-test", "ready")
    open(APP, "a").close()


def app_line():
    with open(APP, "a") as f:
        f.write(json.dumps({"type": "user_activity", "message": "ordinary work"}) + "\n")


def guess(*addresses):
    """15 wrong passwords from each address, all within a minute."""
    env = dict(os.environ, SSH_ASKPASS="/tmp/daily-askpass", SSH_ASKPASS_REQUIRE="force")
    running = [subprocess.Popen(
        ["ssh", "-b", address, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=3", f"{USER}@{address}", "true"],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for address in addresses for _ in range(5)]
    for process in running:
        process.wait(90)


def body():
    setup()
    room = "/tmp/onesec-daily-hook"
    os.makedirs(room, exist_ok=True)
    with open(os.path.join(room, "answer"), "w") as f:
        f.write("200")
    receiver = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.abspath(__file__)), "server", "receiver.py"), HOOK, "8000", room])
    port = free_port()
    monitor = http.server.ThreadingHTTPServer(("127.0.0.1", port), Alive)
    threading.Thread(target=monitor.serve_forever, daemon=True).start()

    engine = Engine({"runtime_watcher": {"process_monitor": False, "realtime_enabled": False}}, extra={
        "alerts": {"webhook_urls": [f"http://{HOOK}:8000/hook"], "alive_url": f"http://127.0.0.1:{port}/ping/my-id",
                   "alive_every": "1m", "silence": {"enabled": True, "learn": True, "unreadable_after": "30s"}},
        "collectors": {"enabled": True, "sources": [{"type": "auth", "log_path": AUTH},
                                                    {"type": "json", "log_path": APP, "expect_every": "1m"}]}})

    def received(alert):
        try:
            with open(os.path.join(room, "got.jsonl"), encoding="utf-8") as f:
                return alert["id"] in f.read()
        except FileNotFoundError:
            return False

    def new(title, before, text=""):
        return [a for a in engine.alerts() if a["id"] not in before and a["title"] == title and text in a["description"]]

    def known_ids():
        return {a["id"] for a in engine.alerts()}

    def cli(*args, ok=True):
        done = sh(BIN, *args, "--config", engine.path, env=engine.env(), check_exit=ok)
        print(f"$ 1sec {' '.join(args)}\n{done.stdout[-1500:]}{done.stderr[-800:]}", flush=True)
        return done

    stop = threading.Event()

    def keep_busy():
        while not stop.wait(10):
            app_line()

    try:
        engine.start()
        threading.Thread(target=keep_busy, daemon=True).start()
        time.sleep(5)

        # 1. A false alarm is kept quiet.
        guess(KNOWN)
        first = wait(lambda: new(GUESSING, set(), KNOWN), 60)
        check(f"{ROW} first alert", first and wait(lambda: received(first[0]), 30),
              f"real wrong passwords from {KNOWN}: {len(first)} alerts, at the receiver: {[received(a) for a in first]}")
        hint = cli("alerts", "false-positive", first[0]["id"])
        check(f"{ROW} command offered", f"alerts ignore {first[0]['id'][:8]}" in hint.stdout + hint.stderr, "marking a false alarm shows the command")
        refused = cli("alerts", "ignore", first[0]["id"], ok=False)
        check(f"{ROW} reason", refused.returncode != 0 and "reason" in refused.stderr, f"without a reason: exit {refused.returncode}")
        cli("alerts", "ignore", first[0]["id"], "--for", "4m", "--reason", "test of a known scanner", "--by", "daily test")
        ends = time.time() + 240

        time.sleep(62)  # the detector counts for a minute
        before = known_ids()
        guess(KNOWN, STRANGER)
        loud = wait(lambda: new(GUESSING, before, STRANGER), 60)
        quiet = wait(lambda: new(GUESSING, before, KNOWN), 30)
        arrived = loud and wait(lambda: received(loud[0]), 30)
        time.sleep(5)
        check(f"{ROW} only the other address is told", arrived and quiet and not any(map(received, quiet)) and time.time() < ends,
              f"{STRANGER}: {len(loud)} alerts, received {bool(arrived)}; {KNOWN}: {len(quiet)} stored, received {[received(a) for a in quiet]}")
        check(f"{ROW} marked", quiet and all(a.get("excepted_by") for a in quiet) and not any(a.get("excepted_by") for a in loud),
              f"kept quiet by {[a.get('excepted_by') for a in quiet]}")
        status = engine.get("/api/v1/status")["alert_exceptions"]
        check(f"{ROW} counted", status["active"] == 1 and status["alerts_kept_quiet"] >= len(quiet), json.dumps(status))

        time.sleep(max(0, ends - time.time()) + 5)
        before = known_ids()
        guess(KNOWN)
        again = wait(lambda: new(GUESSING, before, KNOWN), 60)
        check(f"{ROW} loud after the end", again and wait(lambda: received(again[0]), 30),
              f"after 4 minutes: {len(again)} alerts from {KNOWN}, received {[received(a) for a in again]}")

        # 2. The search finds both.
        for address in (KNOWN, STRANGER):
            events = json.loads(cli("events", "search", "--ip", address, "--type", "auth_failure", "--since", "1h", "--limit", "500", "--json").stdout)
            rows = events["events"]
            check(f"{ROW} events of {address}", len(rows) >= 10 and all(e["source_ip"] == address for e in rows) and events["searched"]["complete"],
                  f"{len(rows)} events, searched {json.dumps(events['searched'])}")
            alerts = json.loads(cli("alerts", "--ip", address, "--text", "sign-in", "--since", "1h", "--json").stdout)
            check(f"{ROW} alerts of {address}", any(a["title"] == GUESSING for a in alerts["alerts"]), f"{alerts['total']} alerts")
        nobody = json.loads(cli("events", "search", "--ip", "192.0.2.99", "--since", "1h", "--json").stdout)
        check(f"{ROW} nothing invented", not nobody["events"] and nobody["searched"]["records"] > 0, json.dumps(nobody["searched"]))
        by_user = json.loads(cli("events", "search", "--user", USER, "--since", "1h", "--limit", "500", "--json").stdout)
        check(f"{ROW} by user", len(by_user["events"]) >= 20, f"{len(by_user['events'])} events of {USER}")

        # 3. A log that stops.
        early = [a["title"] for a in engine.alerts() if a["module"] == "source_watch"]
        check(f"{ROW} no early silence alert", not early, f"{early}")
        stop.set()
        silent = wait(lambda: new("Log Source Went Quiet", set(), APP), 150)
        check(f"{ROW} quiet log", len(silent) == 1 and wait(lambda: received(silent[0]), 30), f"{[a['description'] for a in silent]}")
        app_line()
        back = wait(lambda: new("Log Source Is Back", set(), APP), 60)
        check(f"{ROW} log is back", len(back) == 1, f"{[a['description'] for a in back]}")
        sh("systemctl", "stop", "rsyslog", "syslog.socket", check_exit=False)
        os.rename(AUTH, AUTH + ".away")
        gone = wait(lambda: new("Log Source Cannot Be Read", set(), AUTH), 120)
        check(f"{ROW} missing log", len(gone) == 1, f"{[a['description'] for a in gone]}")
        print(sh(BIN, "status", "--config", engine.path, env=engine.env()).stdout, flush=True)
        os.rename(AUTH + ".away", AUTH)
        sh("systemctl", "start", "rsyslog")
        sh("logger", "-p", "auth.info", "-t", "onesec-test", "back")
        back = wait(lambda: new("Log Source Is Back", set(), AUTH), 120)
        check(f"{ROW} missing log is back", len(back) == 1, f"{[a['description'] for a in back]}")
        check(f"{ROW} alive call", alive_calls and all(path == "/ping/my-id" for path, _ in alive_calls),
              f"{len(alive_calls)} calls, headers {sorted(alive_calls[0][1]) if alive_calls else None}")

        # 4. An engine that is killed says so at the next start, a clean stop does not.
        engine.proc.send_signal(signal.SIGKILL)
        engine.proc.wait(10)
        engine.start()
        unclean = wait(lambda: new("1-SEC Did Not Stop Cleanly", set()), 30)
        check(f"{ROW} killed engine", len(unclean) == 1 and unclean[0]["severity"] == "MEDIUM", f"{[a['description'] for a in unclean]}")
        engine.stop()
        engine.start()
        time.sleep(5)
        status = engine.get("/api/v1/status")
        check(f"{ROW} clean stop", status["last_stop_unclean"] is False, f"last_stop_unclean={status['last_stop_unclean']}")
    except BaseException:
        print(engine.tail(), flush=True)
        raise
    finally:
        stop.set()
        engine.stop()
        receiver.kill()
        monitor.shutdown()
        os.unlink(SSHD)
        sh("systemctl", "restart", "ssh", check_exit=False)


run_row(ROW, body)
