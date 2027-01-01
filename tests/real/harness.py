"""Shared helpers for the tests that run 1-SEC against real tools on a runner.

Each script installs one real tool, starts the real 1sec binary with the
documented collector settings (dry_run), causes harmless events and checks what
the engine says. Every check prints one PASS or FAIL line.
"""

import collections
import glob
import gzip
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

WINDOWS = os.name == "nt"
BINARY = os.path.abspath("1sec.exe" if WINDOWS else "1sec")
HOST = socket.gethostname()
FAILED = []
HOST_ACTIONS = ("block_ip", "kill_process", "quarantine_file", "drop_connection", "disable_user", "command", "chain")


def note(text):
    print(f"     {text}", flush=True)


def check(row, ok, seen):
    print(f"{'PASS' if ok else 'FAIL'} {row}: {seen}", flush=True)
    if not ok:
        FAILED.append(row)
    return ok


def run(*cmd, ok=True, timeout=600, **kw):
    """Runs a command and returns its output. A failure ends the test unless ok=False."""
    print("$ " + " ".join(cmd), flush=True)
    done = subprocess.run(list(cmd), capture_output=True, text=True, errors="replace", timeout=timeout, **kw)
    if ok and done.returncode != 0:
        raise RuntimeError(f"exit {done.returncode}: {done.stdout[-3000:]}\n{done.stderr[-3000:]}")
    return done.stdout + done.stderr


def sh(script, ok=True, timeout=600):
    """Runs a short shell script: bash on Linux, PowerShell on Windows."""
    if WINDOWS:
        return run("powershell", "-NoProfile", "-NonInteractive", "-Command", script, ok=ok, timeout=timeout)
    return run("bash", "-c", script, ok=ok, timeout=timeout)


def fetch(url, dest, sha256):
    print(f"download {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "integration-test"})
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=300) as response, open(dest, "wb") as out:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            out.write(chunk)
    got = digest.hexdigest()
    if got != sha256.lower():
        raise RuntimeError(f"checksum of {url} is {got}, expected {sha256}")
    note(f"sha256 {got} matches the pin")
    return dest


def file_lines(*patterns):
    """Counts the lines in a log and its rotated copies, compressed or not."""
    total, seen = 0, []
    for path in sorted({p for pattern in patterns for p in glob.glob(pattern)}):
        identity = os.stat(path)
        key = (identity.st_dev, identity.st_ino)
        if not WINDOWS and key in seen:  # Wazuh keeps a second name for the same file
            continue
        seen.append(key)
        if path.endswith(".gz"):
            data = gzip.open(path, "rb").read()
        elif path.endswith(".zst"):
            data = subprocess.run(["zstd", "-dcq", path], capture_output=True, check=True).stdout
        else:
            data = open(path, "rb").read()
        count = data.count(b"\n")
        total += count
        note(f"{path}: {count} lines, {len(data)} bytes")
    return total


def raw(what, patterns, *contains):
    """Prints the first line of the tool's own files that holds all the given texts."""
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)) or []:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if all(text in line for text in contains):
                        line = re.sub(r'"(parent_)?exec_id":"[^"]*",?', "", line.strip())
                        # GitHub's log hides what follows "PWD=".
                        note(f"raw line, {what}: " + line.replace("PWD=", "PWD->")[:2000])
                        return
    note(f"raw line, {what}: the tool's files hold no line with {contains}")


def yaml_value(value):
    return json.dumps(value)


class Engine:
    def __init__(self, sources, preset="strict"):
        self.dir = tempfile.mkdtemp(prefix="onesec-")
        self.sources = sources
        self.config = os.path.join(self.dir, "1sec.yaml")
        self.log = os.path.join(self.dir, "engine.log")
        lines = [
            "server:", "  host: 127.0.0.1", "  port: 1780",
            "bus:", "  data_dir: " + yaml_value(os.path.join(self.dir, "nats")),
            "enforcement:", "  enabled: true", "  dry_run: true", f"  preset: {preset}",
            # Only the collected tool is watched: the engine's own sensors are off.
            "modules:", "  runtime_watcher:", "    enabled: true", "    settings:",
            "      process_monitor: false", "      realtime_enabled: false",
            "collectors:", "  enabled: true", "  sources:",
        ]
        for source in sources:
            lines.append(f"    - type: {source[0]}")
            if source[1]:
                lines.append(f"      log_path: {yaml_value(source[1])}")
            if len(source) > 2:  # more settings of this source
                lines += [f"      {key}: {yaml_value(value)}" for key, value in source[2].items()]
        with open(self.config, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        self.env = dict(os.environ, ONESEC_API_KEY=secrets.token_hex(24), NO_COLOR="1")
        self.proc = None

    def start(self):
        print(open(self.config, encoding="utf-8").read(), flush=True)
        self.proc = subprocess.Popen([BINARY, "up", "--config", self.config], cwd=self.dir, env=self.env,
                                     stdout=open(self.log, "ab"), stderr=subprocess.STDOUT)
        for _ in range(60):
            time.sleep(1)
            if self.proc.poll() is not None:
                break
            try:
                self.status()
                note("engine is up")
                return self
            except (RuntimeError, ValueError):
                pass
        self.dump_log()
        raise RuntimeError("the engine did not start")

    def cli(self, *args):
        done = subprocess.run([BINARY, *args, "--config", self.config], cwd=self.dir, env=self.env,
                              capture_output=True, text=True, errors="replace", timeout=60)
        if done.returncode != 0:
            raise RuntimeError(f"1sec {' '.join(args)}: {done.stderr[-1000:]}")
        return done.stdout

    def status(self):
        return json.loads(self.cli("status", "--json"))

    def alerts(self):
        data = json.loads(self.cli("alerts", "--json", "--limit", "100000"))
        return data["alerts"] if isinstance(data, dict) else data

    def get(self, path):
        request = urllib.request.Request("http://127.0.0.1:1780" + path,
                                         headers={"Authorization": "Bearer " + self.env["ONESEC_API_KEY"]})
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode()

    def rows(self):
        """One row per source, from the engine's own counters."""
        return self.status()["file_source_coverage"]["rows"]

    def lines(self, slot=0):
        return self.rows()[slot].get("lines") or 0

    def wait_open(self, slot=0, seconds=45):
        """Waits until the reader of a source has its file open."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            row = self.rows()[slot]
            if row["reader_state"] in ("fresh", "partial") and row["reason"] != "start_failed":
                return row
            time.sleep(1)
        self.dump_log()
        raise RuntimeError(f"the reader never opened its source: {self.rows()[slot]}")

    def settle(self, slot=0, quiet=8, seconds=120):
        """Waits until the line count of a source stops growing."""
        deadline, last, since = time.time() + seconds, -1, time.time()
        while time.time() < deadline:
            now = self.lines(slot)
            if now != last:
                last, since = now, time.time()
            elif time.time() - since >= quiet:
                break
            time.sleep(1)
        return last

    def account(self, row, written, slot=0):
        """Check 1: every line the tool wrote is counted and none is left unread."""
        time.sleep(3)
        got = self.rows()[slot]
        lines, unread = got.get("lines") or 0, got.get("unconfirmed_lines") or 0
        readers = self.status()["file_readers"]
        check(row + " lines", written > 0 and lines == written,
              f"the tool wrote {written} lines, the engine counted {lines} (reader {got['reader_state']}/{got['reason']})")
        check(row + " unread", lines > 0 and unread == 0 and readers["unfinished_at_boundary"] == 0,
              f"{unread} lines not understood, {readers['unfinished_at_boundary']} cut at a file boundary, "
              f"{readers['reopens']} reopens")
        note("status file_readers: " + json.dumps(readers))

    def wait_alert(self, match, seconds=90):
        deadline = time.time() + seconds
        while True:
            found = [a for a in self.alerts() if match(a)]
            if found or time.time() > deadline:
                return found
            time.sleep(3)

    def expect(self, row, what, match, seconds=90):
        """Check 2: the expected alert is raised."""
        found = self.wait_alert(match, seconds)
        if found:
            check(row, True, f"{what}: {brief(found[0])}")
        else:
            check(row, False, f"{what}: no such alert. Alerts present: " +
                  json.dumps(collections.Counter(f"{a['severity']} {a['title']}" for a in self.alerts())))
        return found

    def observed(self, row, kind, alerts):
        """Check 3: a tool's report is marked as observation and starts no response on this computer."""
        if not alerts:
            check(row, False, "there is no alert to judge")
            return
        marked = all(a.get("observation_only") is True and
                     a.get("metadata", {}).get("runtime_event_source") == "collector:" + kind for a in alerts)
        check(row + " marked", marked, f"{len(alerts)} alerts, observation_only={[a.get('observation_only') for a in alerts][:3]} "
              f"source={sorted({str(a.get('metadata', {}).get('runtime_event_source')) for a in alerts})}")
        ids = {a["id"] for a in self.alerts()
               if a.get("metadata", {}).get("runtime_event_source") == "collector:" + kind}
        records = json.loads(self.get("/api/v1/enforce/history?limit=100000")).get("records") or []
        mine = [r for r in records if r.get("alert_id") in ids]
        acted = [r for r in mine if r.get("action") in HOST_ACTIONS and r.get("status") != "SKIPPED"]
        check(row + " no response", bool(mine) and not acted,
              f"{len(ids)} alerts from {kind}, {len(mine)} response records "
              f"{dict(collections.Counter((r.get('action'), r.get('status')) for r in mine))}; "
              f"actions on this computer: {len(acted)}")

    def quiet(self, row, seconds, work):
        """Check 5: an ordinary period raises no HIGH or CRITICAL alert."""
        before = {a["id"] for a in self.alerts()}
        deadline = time.time() + seconds
        while time.time() < deadline:
            work()
            time.sleep(5)
        time.sleep(10)
        new = [a for a in self.alerts() if a["id"] not in before]
        serious = [a for a in new if a["severity"] in ("HIGH", "CRITICAL")]
        note("all alerts of the quiet period: " +
             json.dumps(collections.Counter(f"{a['severity']} {a['title']}" for a in new)))
        for a in serious[:5]:
            note("serious: " + brief(a))
        return check(row, not serious and self.lines() > 0,
              f"{seconds}s of ordinary work, {self.lines()} lines read so far, {len(new)} alerts, {len(serious)} serious")

    def evidence(self):
        """What `1sec modules evidence` says about the runtime module, for the record."""
        done = subprocess.run([BINARY, "modules", "evidence"], input=self.get("/api/v1/modules"),
                              capture_output=True, text=True, errors="replace", timeout=60, env=self.env)
        note("\n".join(line for line in done.stdout.splitlines() if "runtime" in line.lower())[:1500])

    def dump_log(self):
        if os.path.exists(self.log):
            text = open(self.log, encoding="utf-8", errors="replace").read()
            print("----- engine log (end) -----\n" + text[-6000:] + "\n----------------------------", flush=True)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def healthy(self, row):
        """The engine is still up after the tool was removed."""
        try:
            status = self.status()
            state = status["file_source_coverage"]["rows"][0]
            check(row, self.proc.poll() is None and status["status"] == "running",
                  f"engine still running, reader {state['reader_state']}/{state['reason']}")
        except (RuntimeError, ValueError) as err:
            check(row, False, f"engine does not answer: {err}")


def brief(alert):
    meta = alert.get("metadata", {})
    return (f"{alert['severity']} \"{alert['title']}\" source={meta.get('runtime_event_source')} "
            f"host={meta.get('process_host')} observation_only={alert.get('observation_only', False)} "
            f"text={alert.get('description', '')[:260]!r}")


def main(test):
    """Runs a test script and fails the job if any check failed."""
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # the Windows console cannot print every character
    print(f"host {HOST}, {platform.platform()}", flush=True)
    engines = []
    real_start = Engine.start

    def start(engine):
        engines.append(engine)
        return real_start(engine)

    Engine.start = start
    try:
        test()
    except Exception as err:  # a broken step is a failure, never a skip
        import traceback
        traceback.print_exc()
        check("SETUP", False, f"the test could not finish: {err}")
    finally:
        for engine in engines:
            engine.dump_log()
            engine.stop()
        shutil.rmtree("downloads", ignore_errors=True)
    print(f"\n{len(FAILED)} failed checks: {FAILED}", flush=True)
    sys.exit(1 if FAILED else 0)
