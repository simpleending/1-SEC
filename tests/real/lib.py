"""Shared helpers for tests against real systems on throwaway CI runners.

Every check prints one line: "PASS <row>: <what was seen>" or "FAIL ...".
Nothing here may be run on a computer that somebody uses.
"""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("These tests change the firewall, accounts and services. They run only on CI runners.")

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
EXE = str(Path(sys.argv[1]).resolve()) if len(sys.argv) > 1 else ""
FAILED = []
ENGINES = []


def check(row, ok, seen):
    seen = " ".join(str(seen).split())[:400]
    print(f"{'PASS' if ok else 'FAIL'} {row}: {seen}", flush=True)
    if not ok:
        FAILED.append(row)
    return bool(ok)


def note(text):
    print(f"NOTE {text}", flush=True)


def sh(*args, ok=True, timeout=90, **kw):
    """Run a program. With ok=True a failure stops the current part."""
    kw.setdefault("stdin", subprocess.DEVNULL if "input" not in kw else None)
    if kw.get("input") is not None:
        del kw["stdin"]
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True, errors="replace",
                          timeout=timeout, **kw)
    if ok and done.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: exit {done.returncode}: {(done.stdout + done.stderr)[-800:]}")
    return done


def rc(*args, **kw):
    return sh(*args, ok=False, **kw).returncode


def start_sshd(config):
    """A real sshd. It must not punish our many wrong passwords by itself, or it would look like a block."""
    Path(f"{config}").write_text(Path(config).read_text() + "PerSourcePenalties no\n")
    if rc("/usr/sbin/sshd", "-t", "-f", config):  # older versions have no penalties
        Path(config).write_text(Path(config).read_text().replace("PerSourcePenalties no\n", ""))
    Path("/run/sshd").mkdir(exist_ok=True)
    sh("/usr/sbin/sshd", "-f", config)


def wait_for(what, seconds, step=0.5):
    """Ask what() until it returns something true, or return its last answer."""
    end = time.monotonic() + seconds
    while True:
        try:
            got = what()
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            got = None
        if got or time.monotonic() > end:
            return got
        time.sleep(step)


def folder(name):
    return Path(tempfile.mkdtemp(prefix=f"rt-{name}-"))


class Engine:
    """The real "1sec up", in its own folder."""

    def __init__(self, name, config=None, args=(), env=None, exe=None, home=None):
        self.name, self.exe = name, str(exe or EXE)
        self.home = home or folder(name)
        self.log = self.home / "engine.log"
        self.env = dict(os.environ, ONESEC_NO_UPDATE="1", NO_COLOR="1")
        for key in ("ONESEC_CONFIG", "ONESEC_API_KEY", "ONESEC_HOST", "ONESEC_PORT"):
            self.env.pop(key, None)
        self.env.update(env or {})
        self.args = list(args)
        if config is not None:
            (self.home / "1sec.yaml").write_text(config, "utf-8")
            os.chmod(self.home / "1sec.yaml", 0o600)
            self.args += ["--config", "1sec.yaml"]
        self.process = None
        ENGINES.append(self)

    def start(self):
        self.stop()
        if self not in ENGINES:  # so that the end of this part stops it
            ENGINES.append(self)
        if get("/live") is not None:
            raise RuntimeError("another engine already answers on port 1780")
        with open(self.log, "ab") as out:
            self.process = subprocess.Popen([self.exe, "up", "--no-color", *self.args], cwd=self.home,
                                            env=self.env, stdout=out, stderr=out, stdin=subprocess.DEVNULL)
        if not wait_for(lambda: self.process.poll() is None and get("/live") is not None, 60):
            raise RuntimeError(f"engine did not start: {self.tail()}")
        time.sleep(2)  # collectors begin to follow their files
        return self

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(10)

    def kill9(self):
        self.process.kill()
        self.process.wait(10)

    def cli(self, *args, ok=True):
        return sh(self.exe, *args, ok=ok, cwd=self.home, env=self.env)

    def history(self):
        return json.loads(self.cli("enforce", "history", "--format", "json", "--limit", "500").stdout).get("records") or []

    def alerts(self):
        found = json.loads(self.cli("alerts", "--json", "--limit", "500").stdout)
        return found if isinstance(found, list) else found.get("alerts") or []

    def tail(self, lines=40):
        text = self.log.read_text("utf-8", "replace") if self.log.exists() else ""
        return "\n".join(text.splitlines()[-lines:])


def get(path, key=None, port=1780):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if key:
        request.add_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(request, timeout=5) as answer:
            return answer.read()
    except OSError:
        return None


@contextlib.contextmanager
def part(row):
    """One part of a job. An error is a failure of its row, and engines stop."""
    print(f"::group::{row}", flush=True)
    before = len(FAILED)
    try:
        yield
    except Exception as error:  # a broken step must never look like a pass
        check(row, False, f"the test could not finish: {error}")
        traceback.print_exc()
    finally:
        for engine in ENGINES:
            if len(FAILED) > before:
                print(f"--- last lines of engine {engine.name}\n{engine.tail()}", flush=True)
            engine.stop()
        ENGINES.clear()
        print("::endgroup::", flush=True)


def finish():
    if FAILED:
        print(f"{len(FAILED)} checks failed: {', '.join(sorted(set(FAILED)))}")
        sys.exit(1)
    print("All checks passed.")


def api(method, path, key, body=None, port=1780):
    """One call to the engine's REST API. Returns (status, decoded answer)."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            status, raw = answer.status, answer.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, raw.decode(errors="replace")


def send(key, kind, summary, details, source="my_app", **extra):
    """Report an event to the engine the way docs/connect-your-systems.md shows."""
    event = dict(extra, id=str(uuid.uuid4()), timestamp=datetime.now(timezone.utc).isoformat(), source=source,
                 module="external", type=kind, severity="INFO", summary=summary, details=details)
    status, answer = api("POST", "/api/v1/events", key, event)
    if status != 202:
        raise RuntimeError(f"the engine did not accept the event: {status} {answer}")
    return event["id"]


def new_key():
    return "rt-" + os.urandom(16).hex()
