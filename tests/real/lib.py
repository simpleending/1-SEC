"""Shared helpers: run the built 1sec binary and read it through its documented API.

Settings are written as JSON, which the engine reads as YAML.
ONESEC_BIN names the binary built from this branch.
"""
import hashlib
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request

BIN = os.path.abspath(os.environ.get("ONESEC_BIN", "./1sec"))
RESULTS = []


def check(row, ok, seen):
    """Print one PASS or FAIL line. Nothing skipped or unreachable may pass."""
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {row}: {seen}", flush=True)
    return bool(ok)


def run_row(row, body):
    """Run a test body. Any error is a failure, and a row with no check fails."""
    try:
        body()
    except BaseException as error:  # a crash must read as FAIL, never as a pass
        traceback.print_exc()
        check(row, False, f"test did not finish: {type(error).__name__}: {str(error)[:300]}")
    if not RESULTS:
        check(row, False, "no check ran")
    failed = RESULTS.count(False)
    print(f"{row}: {len(RESULTS) - failed} passed, {failed} failed", flush=True)
    sys.exit(1 if failed else 0)


def sh(*args, check_exit=True, **kwargs):
    done = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if check_exit and done.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))} exited {done.returncode}: {(done.stdout + done.stderr)[-1500:]}")
    return done


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(predicate, timeout=30, pause=0.25):
    """Return the first truthy value of predicate, or its last value at the timeout."""
    end = time.monotonic() + timeout
    while True:
        value = predicate()
        if value or time.monotonic() > end:
            return value
        time.sleep(pause)


class Engine:
    """One `1sec up` process with its own folder, ports and API key."""

    def __init__(self, modules=None, extra=None, folder=None, name="engine", netns=None, host="127.0.0.1", tls=None):
        """tls is (certificate, key) for a listener with TLS; the client trusts that certificate."""
        self.tls = tls
        self.folder = folder or tempfile.mkdtemp(prefix="onesec-")
        self.name = name
        self.netns = netns
        self.host = host
        self.port = free_port()
        self.bus_port = free_port()
        self.key = secrets.token_hex(24)
        self.proc = None
        self.config = {
            "server": {"host": host, "port": self.port},
            "bus": {"data_dir": os.path.join(self.folder, "nats"), "port": self.bus_port},
            "enforcement": {"enabled": True, "dry_run": True, "preset": "safe"},
            "modules": {module: {"enabled": True, "settings": settings} for module, settings in (modules or {}).items()},
        }
        self.config.update(extra or {})
        if tls:
            self.config["server"].update(tls_cert=tls[0], tls_key=tls[1])
        self.path = os.path.join(self.folder, f"{name}.json")
        self.log = os.path.join(self.folder, f"{name}.log")

    def env(self):
        return dict(os.environ, ONESEC_API_KEY=self.key, HOME=self.folder, NO_COLOR="1")

    def write_config(self):
        with open(self.path, "w") as f:
            json.dump(self.config, f, indent=1)

    def validate(self):
        self.write_config()
        return sh(BIN, "config", "--validate", "--config", self.path, check_exit=False, env=self.env(), cwd=self.folder)

    def start(self, must_start=True):
        self.write_config()
        command = [BIN, "up", "--config", self.path, "--quiet", "--no-color"]
        if self.netns:
            command = ["ip", "netns", "exec", self.netns] + command
        with open(self.log, "ab") as log:
            self.proc = subprocess.Popen(command, stdout=log, stderr=log, env=self.env(), cwd=self.folder)

        def ready():
            if self.proc.poll() is not None:
                return "exited"
            try:
                return "ready" if self.api("GET", "/health")[0] == 200 else ""
            except OSError:
                return ""

        state = wait(ready, 90)
        if state != "ready" and must_start:
            raise RuntimeError(f"{self.name} did not become ready ({state or 'timeout'}): {self.tail()}")
        return state == "ready"

    def tail(self, limit=3000):
        try:
            with open(self.log, errors="replace") as f:
                return f.read()[-limit:]
        except OSError:
            return "(no log)"

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
        self.proc = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        if exc[0] is not None:
            print(f"--- {self.name} log ---\n{self.tail()}", flush=True)
        self.stop()

    def url(self, path):
        return f"{'https' if self.tls else 'http'}://{self.host}:{self.port}{path}"

    def api(self, method, path, body=None, key=None):
        """Return (status, decoded JSON or text). Raises OSError if unreachable."""
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        request = urllib.request.Request(self.url(path), data=data, method=method)
        request.add_header("Authorization", "Bearer " + (self.key if key is None else key))
        if data is not None:
            request.add_header("Content-Type", "application/json")
        handlers = [urllib.request.ProxyHandler({})]
        if self.tls:
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=self.tls[0])))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=30) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode(errors="replace")

    def get(self, path):
        status, body = self.api("GET", path)
        if status != 200:
            raise RuntimeError(f"GET {path} answered {status}: {body}")
        return body

    def send(self, event, key=None):
        """Post one event and return its ID. The engine must accept it."""
        status, body = self.api("POST", "/api/v1/events", event, key=key)
        if status != 202:
            raise RuntimeError(f"event refused with {status}: {body}")
        return body["event_id"]

    def alerts(self, module=None, kind=None):
        rows = self.get("/api/v1/alerts?limit=10000").get("alerts") or []
        return [a for a in rows if (module is None or a.get("module") == module) and (kind is None or a.get("type") == kind)]

    def alerts_for(self, event_id, module=None):
        """Alerts about one posted event: named directly, or as the input of a derived event."""
        return [a for a in self.alerts(module)
                if event_id in (a.get("event_ids") or []) or (a.get("metadata") or {}).get("parent_event_id") == event_id]

    def flagged(self, event_id, modules, timeout=4):
        """What an integration does before it lets a request on: wait for a finding of MEDIUM or worse."""
        def found():
            return [a for module in modules for a in self.alerts_for(event_id, module) if a.get("severity") in ("MEDIUM", "HIGH", "CRITICAL")]
        return wait(found, timeout)

    def evidence(self, module):
        for entry in self.get("/api/v1/modules")["modules"]:
            if entry["name"] == module:
                if "evidence" not in entry:
                    raise RuntimeError(f"module {module} shows no evidence: {json.dumps(entry)[:500]}")
                return entry["evidence"]
        raise RuntimeError(f"module {module} is not listed")


def kinds(alerts):
    return sorted({a.get("type") for a in alerts})
