"""Daily use: keep a false alarm quiet, search the past, notice a log that stops.

Run as root on a throwaway Linux machine. Wrong passwords reach a real sshd from
two addresses. The webhook receiver has an address from a documentation range,
because the engine refuses receivers on this computer and in private networks.
No account or outside service is used.

With "desk" as argument: three people with keys of their own try the same calls,
and the trail of what they did goes to a second program over TLS, where this test
checks the chain of hashes by itself. A real Prometheus reads the numbers. 1,000
lines of the list of leaked passwords (from its public address, which needs no
account) are looked up. Small limits must really delete old events and archives.
"""
import hashlib
import http.server
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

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


def reads(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "1sec-trial"}), timeout=60) as answer:
        return answer.read().decode()


class Collector:
    """`1sec audit-collector` with a certificate of its own."""

    def __init__(self, folder, source, token):
        self.folder, self.port, self.proc = folder, free_port(), None
        self.cert, key, self.path = (os.path.join(folder, n) for n in ("collector.pem", "collector.key", "collector.json"))
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5", "-subj", "/CN=collector", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", self.cert)
        with open(self.path, "w") as f:
            json.dump({"server": {"host": "127.0.0.1", "port": self.port, "tls_cert": self.cert, "tls_key": key},
                       "audit_receiver": {"enabled": True, "dir": os.path.join(folder, "trail"), "sources": [{"id": source, "token": token}]}}, f)
        os.chmod(self.path, 0o600)

    def start(self):
        self.log = open(os.path.join(self.folder, "collector.log"), "ab")
        self.proc = subprocess.Popen([BIN, "audit-collector", "--config", self.path], stdout=self.log, stderr=self.log, cwd=self.folder)

        def open_door():
            with socket.socket() as s:
                return s.connect_ex(("127.0.0.1", self.port)) == 0
        if not wait(open_door, 60):
            raise RuntimeError("the collector did not start: " + open(self.log.name).read()[-1500:])

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(30)
            self.proc = None

    def text(self):
        found = ""
        for root, _, names in os.walk(os.path.join(self.folder, "trail")):
            for name in names:
                with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
                    found += f.read()
        return found

    def records(self):
        rows = [json.loads(line).get("record") for line in self.text().splitlines() if line.startswith("{") and line.endswith("}")]
        return [r for r in rows if r]


def whole_chain(records):
    """Each record names the hash of the one before, and its own is right."""
    before, number = None, 0
    for r in records:
        text = json.dumps(dict(r, hash=""), separators=(",", ":"), ensure_ascii=False)
        if hashlib.sha256(text.encode()).hexdigest() != r["hash"] or before is not None and r["previous_hash"] != before or r["sequence"] != number + 1:
            return False
        before, number = r["hash"], r["sequence"]
    return number > 0


def people(folder):
    token = "1sec_audit_" + secrets.token_urlsafe(40)
    os.environ["ONESEC_AUDIT_TOKEN"] = token
    collector = Collector(folder, "desk-engine", token)
    collector.start()
    engine = Engine({"runtime_watcher": {"process_monitor": False, "realtime_enabled": False}}, folder=tempfile.mkdtemp(dir=folder), extra={
        "operators": {"enabled": True},
        "audit": {"enabled": True, "source_id": "desk-engine", "endpoint": f"https://127.0.0.1:{collector.port}/api/v1/audit/ingest", "ca_file": collector.cert}})
    until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
    try:
        engine.start()
        keys = {}
        for name, role in (("vera", "viewer"), ("anton", "analyst"), ("boss", "administrator")):
            status, answer = engine.api("POST", "/api/v1/operators", {"id": name, "role": role, "expires_at": until})
            if status != 201:
                raise RuntimeError(f"{name} was not enrolled: {status} {answer}")
            keys[name] = answer["token"]
        for _ in range(12):
            engine.send({"module": "trial", "type": "auth_failure", "severity": "LOW", "source_ip": KNOWN, "details": {"username": "root"}})
        alert = wait(lambda: [a for a in engine.alerts("auth_fortress") if a["status"] == "OPEN"], 60)[0]["id"]

        calls = (("read the alerts", "GET", "/api/v1/alerts", None, (200, 200)),
                 ("handle an alert", "PATCH", f"/api/v1/alerts/{alert}", {"status": "ACKNOWLEDGED"}, (403, 200)),
                 ("search events", "GET", "/api/v1/events?limit=5", None, (403, 200)),
                 ("add a person", "POST", "/api/v1/operators", {"id": "mallory", "role": "administrator", "expires_at": until}, (403, 403)),
                 ("block an address", "POST", "/api/v1/enforce/block", {"target": STRANGER, "duration": "10m"}, (403, 403)),
                 ("delete all alerts", "POST", "/api/v1/alerts/clear", {}, (403, 403)))
        for what, method, path, body, want in calls:
            got = tuple(engine.api(method, path, body, key=keys[name])[0] for name in ("vera", "anton"))
            check(f"{ROW} {what}", got == want, f"viewer and analyst get {got}, want {want}")
        check(f"{ROW} the administrator", engine.api("GET", "/api/v1/operators", key=keys["boss"])[0] == 200 and [o["id"] for o in engine.api("GET", "/api/v1/operators", key=keys["boss"])[1]["operators"]].count("mallory") == 0,
              "may list the people, and nobody was added by the others")
        check(f"{ROW} alert is kept", any(a["id"] == alert and a["status"] == "ACKNOWLEDGED" for a in engine.alerts()), "the alert is still there, handled by anton")

        def about(actor, route):
            return [r["event"] for r in collector.records() if r["event"].get("actor") == actor and r["event"].get("route", "").startswith(route)]
        handled = wait(lambda: (lambda rows: rows if len(rows) >= 2 else None)(about("anton", "/api/v1/alerts/")), 60) or []
        check(f"{ROW} trail", [(e["kind"], e.get("status", 0)) for e in handled] == [("request_intent", 0), ("request_result", 200)] and about("anton", "/api/v1/events") and not about("vera", "/api/v1/alerts/"),
              f"at the other program: {[(e['kind'], e['method'], e.get('status')) for e in handled]} by anton, who also searched the events; vera changed nothing")

        def refusals():
            return sum(r["event"].get("count", 0) for r in collector.records() if r["event"]["kind"] == "request_denied")
        wait(lambda: refusals() >= 8, 90, 1)
        refused = refusals()
        check(f"{ROW} trail counts refusals", refused >= 8, f"{refused} refused calls were counted, want at least 8")
        check(f"{ROW} trail is whole", whole_chain(collector.records()), f"{len(collector.records())} records, each hash computed again here")
        text = collector.text()
        check(f"{ROW} trail holds no key", text and not any(k in text for k in (*keys.values(), engine.key, token)), f"{len(text)} letters searched")

        collector.stop()
        status = engine.api("PATCH", f"/api/v1/alerts/{alert}", {"status": "RESOLVED"}, key=keys["anton"])[0]
        check(f"{ROW} no trail, no change", status == 503 and any(a["id"] == alert and a["status"] == "ACKNOWLEDGED" for a in engine.alerts()), f"with the other program away, anton gets {status}")
        collector.start()
        again = wait(lambda: engine.api("PATCH", f"/api/v1/alerts/{alert}", {"status": "RESOLVED"}, key=keys["anton"])[0] == 200, 120, 3)
        check(f"{ROW} trail is back", again and whole_chain(collector.records()), "anton can work again, and the chain has no hole")

        if engine.api("POST", "/api/v1/operators/vera/revoke", key=keys["boss"])[0] != 200:
            raise RuntimeError("vera could not be removed")
        status = engine.api("GET", "/api/v1/alerts", key=keys["vera"])[0]
        check(f"{ROW} a person who left", status in (401, 403), f"the key of vera answers {status}")
        prometheus(engine, folder)
        engine.stop()
        engine.config["operators"]["require_named"] = True
        engine.start()
        got = engine.api("GET", "/api/v1/alerts")[0], engine.api("GET", "/api/v1/alerts", key=keys["anton"])[0]
        check(f"{ROW} only named people", got[0] in (401, 403) and got[1] == 200, f"the shared key and the key of anton answer {got}")
    except BaseException:
        print(engine.tail(), flush=True)
        raise
    finally:
        engine.stop()
        collector.stop()
        os.environ.pop("ONESEC_AUDIT_TOKEN")


def prometheus(engine, folder):
    image, port = os.environ["PROMETHEUS_IMAGE"], free_port()
    page = urllib.request.Request(engine.url("/api/v1/metrics/prometheus"), headers={"Authorization": "Bearer " + engine.key})
    with urllib.request.urlopen(page, timeout=30) as answer:
        numbers = answer.read().decode()
    lint = subprocess.run(["docker", "run", "--rm", "-i", "--entrypoint", "promtool", image, "check", "metrics"], input=numbers, capture_output=True, text=True, timeout=300)
    check(f"{ROW} promtool", lint.returncode == 0, f"exit {lint.returncode}: {(lint.stdout + lint.stderr)[-400:].strip() or 'nothing to say'}")
    with open(os.path.join(folder, "1sec.key"), "w") as f:
        f.write(engine.key)
    with open(os.path.join(folder, "prometheus.yml"), "w") as f:
        f.write(f"""global: {{scrape_interval: 2s}}
scrape_configs:
  - job_name: 1sec
    metrics_path: /api/v1/metrics/prometheus
    authorization:
      credentials_file: /desk/1sec.key
    static_configs:
      - targets: ["127.0.0.1:{engine.port}"]
""")
    os.chmod(folder, 0o755)
    for name in ("1sec.key", "prometheus.yml"):
        os.chmod(os.path.join(folder, name), 0o644)
    sh("docker", "run", "-d", "--rm", "--name", "desk-prometheus", "--network", "host", "-v", f"{folder}:/desk:ro", image,
       "--config.file=/desk/prometheus.yml", f"--web.listen-address=127.0.0.1:{port}", timeout=300)
    try:
        def value(query):
            try:
                rows = json.loads(reads(f"http://127.0.0.1:{port}/api/v1/query?query={urllib.parse.quote(query)}"))["data"]["result"]
            except OSError:
                return None
            return float(rows[0]["value"][1]) if rows else None
        up = wait(lambda: value('up{job="1sec"}') == 1, 90, 1)
        kept = len(engine.alerts())
        same = wait(lambda: value("onesec_alerts_kept") == kept, 30, 1)
        check(f"{ROW} Prometheus", up and same and value('onesec_module_running{module="auth_fortress"}') == 1,
              f"up {value('up')}, alerts there {value('onesec_alerts_kept')} and in the engine {kept}")
    finally:
        sh("docker", "rm", "-f", "desk-prometheus", check_exit=False)


def leaked(folder):
    """The list is ordered by hash. All lines that begin with the same five letters are a true piece of it."""
    known = hashlib.sha1(b"password").hexdigest().upper()
    lines = [known[:5] + line.strip() for line in reads("https://api.pwnedpasswords.com/range/" + known[:5]).splitlines()]
    seen = next(int(line.split(":")[1]) for line in lines if line.startswith(known))
    path = os.path.join(folder, "pwned.txt")
    with open(path, "w") as f:
        f.write("\r\n".join(lines) + "\r\n")
    nobody = hashlib.sha1(secrets.token_bytes(20)).hexdigest().upper()
    missing = known[:5] + nobody[5:]  # in the middle of the list
    other = hashlib.sha1(b"123456").hexdigest().upper()
    def ask(engine, value):
        status, answer = engine.api("POST", "/api/v1/passwords/check", {"hash": value})
        return answer if status == 200 else {"answer": f"HTTP {status}"}

    # A file answers for every hash of its kind, so the question over the internet has an engine without one.
    with Engine({"auth_fortress": {"leaked_passwords": {"online": True}}}, folder=tempfile.mkdtemp(dir=folder)) as asking:
        online, nowhere = ask(asking, other), ask(asking, nobody)
        check(f"{ROW} not leaked, asked online", nowhere["answer"] == "not_found" and nowhere["source"] == "online", f"a made-up hash: {nowhere}")
    engine = Engine({"auth_fortress": {"leaked_passwords": {"hash_file": path}}}, folder=tempfile.mkdtemp(dir=folder))
    with engine:
        found, absent = ask(engine, known), ask(engine, missing)
        check(f"{ROW} leaked", len(lines) >= 500 and found["answer"] == "found" and found["seen"] == seen and found["source"] == "file", f"{len(lines)} real lines; the word password: {found}, the list says {seen}")
        check(f"{ROW} not leaked", absent["answer"] == "not_found", f"a made-up hash between them: {absent}")
        check(f"{ROW} leaked, asked online", online["answer"] == "found" and online["source"] == "online" and online["seen"] > 1_000_000, f"123456: {online}")
        with open(os.path.join(folder, "people.txt"), "w") as f:
            f.write(f"ana:{known}\nben:{missing}\n")
        done = sh(BIN, "check", "--passwords", f.name, "--format", "json", "--config", engine.path, env=engine.env(), cwd=folder, check_exit=False)
        rows = {r["name"]: r["answer"] for r in json.loads(done.stdout)["passwords"]}
        check(f"{ROW} a whole file", done.returncode == 1 and rows == {"ana": "found", "ben": "not_found"}, f"exit {done.returncode}: {rows}")
        texts = done.stdout + done.stderr + engine.tail(1 << 20)
        check(f"{ROW} no hash in the output", not any(h in texts.upper() for h in (known, missing, other)), "the output and the log of the engine were searched")


def storage(folder):
    """90 MB of events with a limit of 64 MB, and an archive with one of 10 MB."""
    def size(path):
        return sum(os.path.getsize(os.path.join(root, n)) for root, _, names in os.walk(path) for n in names) / (1 << 20)

    archive = os.path.join(folder, "archive")
    engine = Engine({}, folder=tempfile.mkdtemp(dir=folder), extra={"archive": {"enabled": True, "dir": archive, "rotate_bytes": 2 << 20, "keep_mb": 10}})
    engine.config["bus"]["keep"] = {"events_mb": 64}

    def search(address):
        # An alert leaves an event of its own, so only the kind that was sent counts.
        done = sh(BIN, "events", "search", "--ip", address, "--type", "lab_note", "--since", "1h", "--json", "--config", engine.path, env=engine.env(), cwd=folder)
        answer.update(json.loads(done.stdout))
        return len(answer["events"])

    answer = {}

    def note(address):
        engine.send({"module": "trial", "type": "lab_note", "severity": "INFO", "source_ip": address, "details": {"note": secrets.token_hex(30000)}})

    with engine:
        note("192.0.2.1")
        for _ in range(5):
            note("192.0.2.5")
        here = wait(lambda: search("192.0.2.1") == 1, 30, 1)
        before = size(engine.config["bus"]["data_dir"])
        for _ in range(1500):
            note("192.0.2.5")
        note("192.0.2.9")
        newest = wait(lambda: search("192.0.2.9") == 1, 60, 1)
        oldest, grown = search("192.0.2.1"), size(engine.config["bus"]["data_dir"]) - before
        check(f"{ROW} old events go", here and newest and oldest == 0 and grown < 90, f"after 90 MB of events: the first one is found {oldest} times, the last one {bool(newest)}; the store grew by {grown:.0f} MB; before that it was found: {here}; {answer['searched']}")
        full = wait(lambda: size(archive) > 20, 60, 1)
        held = size(archive)
    with engine:
        small = wait(lambda: size(archive) <= 10, 60, 1)
        shown = sh(BIN, "archive", "status", "--config", engine.path, env=engine.env(), cwd=folder, check_exit=False)
        check(f"{ROW} old archives go", full and small and size(archive) > 2, f"the archive had {held:.0f} MB and has {size(archive):.0f} MB after the cleaning; status exits {shown.returncode}")


def desk():
    for part in (people, leaked, storage):
        folder = tempfile.mkdtemp(prefix="desk-")
        part(folder)


run_row(ROW, desk if "desk" in sys.argv[1:] else body)
