"""The key of a cloud model in a file, on Linux, macOS, Windows and in a container.

A small server on this computer stands in for the provider: the system trusts its
certificate, and the hosts file sends the name of the provider to it. So this shows
what 1-SEC sends and when it refuses, never that the real service answers.

Needs: openssl, the right to change the hosts file and the trusted certificates,
ONESEC_BIN. IMAGE runs the engine in a container too (Linux only).
"""
import glob
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lib import BIN, Engine, check, run_row, sh, wait

ROW = "A1-cloud-key"
NAME, MODEL = "api.anthropic.com", "claude-haiku-5-5"
WINDOWS, MAC = os.name == "nt", sys.platform == "darwin"
SUDO = [] if WINDOWS else ["sudo"]
NAMES = ("kim", "larsen", "pay-db", "203.0.113.9", "10.1.2.3")
KEY = "sk-" + "ant-" + "api03-" + secrets.token_hex(24)
ANSWER = {"summary": "USER_1 was guessed from PUBLIC_ADDRESS_1.", "verdict": "likely_real", "next_steps": ["Ask USER_1."],
          "reasons": [{"text": "Many failures for USER_1.", "evidence": [1]}]}


def stand_in(folder):
    """Answers like the provider and keeps what arrives."""
    class Provider(BaseHTTPRequestHandler):
        def reply(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def keep(self, body):
            path = os.path.join(folder, f"{time.time_ns()}.json")
            with open(path + ".part", "w", encoding="utf-8") as f:
                json.dump({"method": self.command, "path": self.path, "key": self.headers.get("Authorization", ""), "body": body}, f)
            os.replace(path + ".part", path)

        def do_GET(self):
            self.keep("")
            self.reply({"id": MODEL, "type": "model"})

        def do_POST(self):
            self.keep(self.rfile.read(int(self.headers["Content-Length"])).decode())
            self.reply({"type": "message", "id": "m1", "role": "assistant", "model": MODEL, "stop_reason": "end_turn", "stop_details": None, "container": None,
                        "content": [{"type": "text", "text": json.dumps(ANSWER), "citations": None}],
                        "usage": {"input_tokens": 900, "output_tokens": 90, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
                                  "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}, "output_tokens_details": {"thinking_tokens": 0},
                                  "server_tool_use": {"web_fetch_requests": 0, "web_search_requests": 0}, "service_tier": "standard", "speed": "standard", "inference_geo": "global"}})

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 443), Provider)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(folder, "server.crt"), os.path.join(folder, "server.key"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("ready", flush=True)
    server.serve_forever()


def trust(folder):
    """Make a certificate for the name, let this throwaway computer trust it, and send the name here."""
    at = lambda name: os.path.join(folder, name)
    for who, kind in (("Test authority", "ca"), (NAME, "server")):
        with open(at(kind + ".cnf"), "w") as f:
            f.write(f"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN={who}\n[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-config", at("ca.cnf"), "-keyout", at("ca.key"), "-out", at("ca.crt"))
    sh("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", at("server.cnf"), "-keyout", at("server.key"), "-out", at("server.csr"))
    with open(at("san.txt"), "w") as f:
        f.write(f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n")
    sh("openssl", "x509", "-req", "-in", at("server.csr"), "-CA", at("ca.crt"), "-CAkey", at("ca.key"), "-set_serial", "7", "-days", "20", "-extfile", at("san.txt"), "-out", at("server.crt"))
    if WINDOWS:
        sh("certutil", "-addstore", "-f", "Root", at("ca.crt"))
        with open(r"C:\Windows\System32\drivers\etc\hosts", "a") as f:
            f.write(f"\n127.0.0.1 {NAME}\n")
        return
    if MAC:
        sh("sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", at("ca.crt"))
    else:
        sh("sudo", "cp", at("ca.crt"), "/usr/local/share/ca-certificates/onesec-test.crt")
        sh("sudo", "update-ca-certificates")
    sh("sudo", "sh", "-c", f"echo '127.0.0.1 {NAME}' >> /etc/hosts")


def arrived(folder):
    rows = []
    for path in sorted(glob.glob(os.path.join(folder, "[0-9]*.json"))):
        with open(path, encoding="utf-8") as f:
            rows.append(json.load(f))
    return rows


def write_key(path, text, others=False):
    if os.path.exists(path):
        os.remove(path)
    with open(path, "w", newline="") as f:
        f.write(text)
    if WINDOWS:
        sh("icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:R", "*S-1-5-32-544:F")
        if others:
            sh("icacls", path, "/grant", "*S-1-5-32-545:R")
        print("    ", " ".join(sh("icacls", path).stdout.split())[:400], flush=True)
    else:
        os.chmod(path, 0o644 if others else 0o600)


class Container(Engine):
    """The same program in a container, as user 1000 like in our image."""

    def __init__(self, *args, mounts=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.mounts, self.container = mounts, "onesec-" + secrets.token_hex(4)

    def start(self, must_start=True):
        self.write_config()
        sh("sudo", "chown", "-R", "1000:1000", self.folder)  # the engine keeps its data in a folder of its own account
        sh("sudo", "chmod", "-R", "a+rwX", self.folder)
        sh("docker", "run", "-d", "--name", self.container, "--network", "host", "--add-host", NAME + ":127.0.0.1", "--user", "1000:1000", "-e", "ONESEC_API_KEY=" + self.key, "-e", "HOME=" + self.folder,
           "-v", f"{self.folder}:{self.folder}", "-v", f"{BIN}:/bin/1sec:ro", "-v", "/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro",
           *[x for m in self.mounts for x in ("-v", m + ":ro")], os.environ["IMAGE"], "/bin/1sec", "up", "--config", self.path, "--quiet", "--no-color")

        def ready():
            try:
                return self.api("GET", "/health")[0] == 200
            except OSError:
                return False

        if not wait(ready, 60):
            raise RuntimeError(f"the container did not become ready: {self.tail()}")
        return True

    def tail(self, limit=3000):
        done = subprocess.run(["docker", "logs", self.container], capture_output=True, text=True)
        return (done.stdout + done.stderr)[-limit:]

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.container], capture_output=True)


def settings(key_file, attempts=3):
    return {"auth_fortress": {}, "ai_analysis_engine": {"alert_explain": {"confirm_alert_details_shared_cloud": True, "key_file": key_file, "direct": {
        "provider": "anthropic", "model": MODEL, "approved_total_attempts": attempts, "confirm_retention_and_price_reviewed": True}}}}


def guessed(engine):
    for _ in range(25):
        engine.send({"source": "lab", "type": "login_failure", "severity": "MEDIUM", "summary": "failed sign-in of kim.larsen", "source_ip": "203.0.113.9", "dest_ip": "10.1.2.3",
                     "details": {"username": "kim.larsen", "host_id": "pay-db-07"}})
    engine.send({"source": "lab", "type": "login_success", "severity": "INFO", "summary": "sign-in of kim.larsen", "source_ip": "203.0.113.9", "dest_ip": "10.1.2.3",
                 "details": {"username": "kim.larsen", "host_id": "pay-db-07"}})
    found = wait(lambda: [a for a in engine.alerts("auth_fortress") if "kim.larsen" in a["description"]], 20)
    if not found:
        raise RuntimeError(f"no alert names the person: {[(a['type'], a['description']) for a in engine.alerts('auth_fortress')]}")
    return found[0]["id"]


def explain(engine, alert, *options):
    done = sh(BIN, "alerts", "explain", alert, "--json", "--config", engine.path, "--api-key", engine.key, *options, check_exit=False, env=engine.env(), cwd=engine.folder, encoding="utf-8")
    if not done.stdout.startswith("{"):
        raise RuntimeError(f"explain printed no JSON: {(done.stdout + done.stderr)[-500:]}")
    return json.loads(done.stdout), done.stdout + done.stderr


def here(box):
    key_file = os.path.join(box, "model.key")
    write_key(key_file, KEY + ("\r\n" if WINDOWS else "\n"), others=True)
    engine = Engine(settings(key_file))
    with engine:
        alert, texts = guessed(engine), []

        def ask(*options):
            out, text = explain(engine, alert, *options)
            texts.append(text)
            return out

        out = ask()
        check(ROW, out["reason"] == "key_file_open_to_others" and not arrived(box), f"a key that others can read is refused and nothing is sent: {out['message']}")
        write_key(key_file, "the recipe of my aunt")
        out = ask()
        check(ROW, out["reason"] == "key_file_holds_no_key" and "aunt" not in texts[-1] and not arrived(box), f"a file without a key: {out['message']}")
        write_key(key_file, KEY)
        shown, before = ask("--show-prompt"), len(arrived(box))
        check(ROW, before == 0 and shown["request"] and shown["destination"].startswith(f"https://{NAME}/"), f"--show-prompt sends nothing: {len(shown['request'])} bytes")
        out, got = ask(), arrived(box)
        bodies = [row for row in got if row["method"] == "POST"]
        check(ROW, out.get("usable") is True and len(bodies) == 1, f"the closed key works: {out.get('reason') or out['summary']}, {[(r['method'], r['path']) for r in got]}")
        check(ROW, all(row["key"] == "Bearer " + KEY for row in got) and len(got) == 2, "the provider gets the key of the file, and nobody is asked twice")
        check(ROW, bodies[0]["body"] == shown["request"], "what --show-prompt shows is what arrives, to the last letter")
        leaked = [name for name in NAMES if any(name in json.dumps(row).lower() for row in got)]
        check(ROW, not leaked and "USER_1" in bodies[0]["body"], f"no name or address arrives: {leaked}")
        check(ROW, "kim.larsen" in out["summary"] and "203.0.113.9" in out["summary"], f"the person gets the real names back: {out['summary']}")
    # The number of paid questions outlives a restart.
    with engine:
        alert = guessed(engine)
        used = [ask().get("reason", "") for _ in range(3)]
        check(ROW, used == ["", "", "attempt_limit_unavailable_or_exhausted"] and len([r for r in arrived(box) if r["method"] == "POST"]) == 3, f"three questions are approved, also over a restart: {used}")
        texts += [json.dumps(engine.get("/api/v1/status")), json.dumps(engine.alerts())]
    texts.append(engine.tail(10_000_000))
    for path in glob.glob(engine.folder + "/**/*", recursive=True):
        if os.path.isfile(path):
            with open(path, errors="replace") as f:
                texts.append(f.read())
    check(ROW, not any(KEY in text for text in texts), f"the key stands in no output, log, status or file of the engine: {len(texts)} texts")


def container(box):
    key_file = os.path.join(box, "container.key")
    write_key(key_file, KEY, others=True)
    for target, reason, what in (("/run/secrets/model_key", "", "a secret of the container works"), ("/etc/model.key", "key_file_open_to_others", "an open file elsewhere in the container is refused")):
        before = len(arrived(box))
        with Container(settings(target), mounts=[f"{key_file}:{target}"]) as engine:
            out, _ = explain(engine, guessed(engine))
            sent = len(arrived(box)) - before
            check(ROW, out.get("reason", "") == reason and sent == (0 if reason else 2), f"{what}: {out.get('reason') or out['summary']}, {sent} requests")
            if not reason:
                shutil.copy(key_file, key_file + ".closed")
                sh("sudo", "chown", "1000:1000", key_file + ".closed")
                sh("sudo", "chmod", "400", key_file + ".closed")
    with Container(settings("/run/secrets/model_key"), mounts=[f"{key_file}.closed:/run/secrets/model_key"]) as engine:
        out, _ = explain(engine, guessed(engine))
        check(ROW, out.get("usable") is True, f"and so does one that is closed on the host: {out.get('reason') or out['summary']}")


def main():
    box = tempfile.mkdtemp(prefix="provider-")
    trust(box)
    process = subprocess.Popen([*SUDO, sys.executable, os.path.abspath(__file__), "stand-in", box], stdout=subprocess.PIPE, text=True)
    try:
        if process.stdout.readline().strip() != "ready":
            raise RuntimeError("the stand-in did not start")
        here(box)
        if os.environ.get("IMAGE"):
            container(box)
    finally:
        sh(*SUDO, "kill", str(process.pid), check_exit=False) if SUDO else process.terminate()


if __name__ == "__main__":
    if sys.argv[1:2] == ["stand-in"]:
        stand_in(sys.argv[2])
    else:
        run_row(ROW, main)
