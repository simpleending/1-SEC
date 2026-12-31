"""The process monitor and kill_process on real processes.

Usage (as administrator, on a CI runner): process.py ./1sec

M14: the engine started with no settings sees a real harmless command.
Response: a real harmless process is ended only when the conditions in
docs/connect-your-systems.md ("Runtime process containment") hold.
"""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from lib import Engine, check, finish, folder, new_key, note, part, send, sh, wait_for

KEY = new_key()
HOST = socket.gethostname()
PROGRAMS = folder("programs")
EXE_SUFFIX = ".exe" if os.name == "nt" else ""


def build():
    """A program that only sleeps, under a name that the engine treats as a miner."""
    shutil.copy(Path(__file__).with_name("sleeper.go.txt"), PROGRAMS / "main.go")
    for name in ("xmrig", "quietwork"):
        sh("go", "build", "-o", PROGRAMS / (name + EXE_SUFFIX), PROGRAMS / "main.go", timeout=300)


def run(name):
    process = subprocess.Popen([str(PROGRAMS / (name + EXE_SUFFIX))])
    time.sleep(1)
    if process.poll() is not None:
        raise RuntimeError(f"{name} did not stay running")
    return process


def settings(dry_run=False):
    return f"""bus:
  data_dir: "./data/nats"
modules:
  runtime_watcher:
    enabled: true
    settings:
      process_monitor: true  # docs/optional-checks.md: needed on Windows and macOS with own settings
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: safe
  policies:
    runtime_watcher:
      enabled: true
      min_severity: HIGH
      cooldown_seconds: 1
      max_actions_per_min: 60
      actions:
        - action: kill_process
          min_severity: HIGH
"""


def report(process, name="xmrig", host=HOST, source="my_agent", **more):
    details = {"process_id": str(process.pid), "process_name": name, "command_line": str(PROGRAMS / name)}
    if host:
        details["hostname"] = host
    details.update(more)
    return send(KEY, "process_start", "A program started", details, source=source)


def seen(engine, pid):
    return [a for a in engine.alerts() if str((a.get("metadata") or {}).get("process_id", "")
            or (a.get("metadata") or {}).get("reported_process_id", "")) == str(pid)]


def reported(engine, pid):
    """Alerts raised from a report (not from the engine's own process monitor) about this process."""
    return [a for a in seen(engine, pid)
            if (a.get("metadata") or {}).get("runtime_event_source") != "process_poll"]


def kills(engine, status):
    return [r for r in engine.history() if r["action"] == "kill_process" and r["status"] == status]


def monitor():
    """M14: no settings at all, a real command, a real alert."""
    engine = Engine("zero-config").start()
    time.sleep(3)
    commands = {"renamed miner": [str(PROGRAMS / ("xmrig" + EXE_SUFFIX))]}
    if shutil.which("nc"):
        commands["netcat listener"] = [shutil.which("nc"), "-l", "127.0.0.1", "45123"]
    elif os.name != "nt":
        check("M14 netcat listener", False, "nc is not installed, so this command could not be run")
    for label, command in commands.items():
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL)
        found = wait_for(lambda: [a for a in seen(engine, process.pid) if a["module"] == "runtime_watcher"], 30)
        time.sleep(1)
        alive = process.poll() is None
        check(f"M14 {label}", found and alive,
              f"real command {command[0]} (pid {process.pid}): alerts {[(a['severity'], a['title']) for a in found or []]}, "
              f"still running={alive}")
        process.kill()
        process.wait()
    sources = sorted({str((a.get("metadata") or {}).get("runtime_event_source")) for a in engine.alerts()
                      if a["module"] == "runtime_watcher"})
    check("M14 source", "process_poll" in sources,
          f"the alerts come from the engine's own process monitor: runtime_event_source {sources}")


def response():
    engine = Engine("kill", settings(), env={"ONESEC_API_KEY": KEY}).start()
    time.sleep(3)

    process = run("xmrig")
    found = wait_for(lambda: seen(engine, process.pid), 30)
    time.sleep(4)
    check("PROCESS own observation", found and process.poll() is None,
          f"seen only by the engine's own process monitor: {len(found or [])} alerts, still running={process.poll() is None}")
    process.kill()

    cases = {
        "another host": dict(host="some-other-host"),
        "no host": dict(host=None),
        "syslog sender": dict(source="syslog"),
        "in a container": dict(container_id="0f3a9c"),
        "conflicting pids": dict(pid="1"),
        "not a suspicious program": dict(name="quietwork"),
    }
    for label, change in cases.items():
        name = change.get("name", "xmrig")
        process = run(name)
        earlier = {r["id"] for r in engine.history()}
        report(process, **change)
        # Kept must mean: the engine raised its alert and still did not end the process.
        alerted = name == "quietwork" or bool(wait_for(lambda: reported(engine, process.pid), 20))
        time.sleep(5)
        records = [f"{r['status']} {r['target']}: {r.get('error') or r['details']}" for r in engine.history()
                   if r["action"] == "kill_process" and r["id"] not in earlier]
        check(f"PROCESS kept, {label}", alerted and process.poll() is None,
              f"{name} pid {process.pid} alerted={alerted}, still running={process.poll() is None}, records {records[:2]}")
        process.kill()

    process = run("xmrig")
    report(process)
    ended = wait_for(lambda: process.poll() is not None, 20)
    done = wait_for(lambda: [r for r in kills(engine, "SUCCESS") if r["target"] == str(process.pid)], 10)
    check("PROCESS stopped", ended and done,
          f"eligible report on this host: pid {process.pid} ended={bool(ended)}, record "
          f"{done[0]['details'] if done else [(r['status'], r['target'], r.get('error')) for r in engine.history()][-4:]}")
    process.kill()
    engine.stop()

    engine = Engine("kill-dry-run", settings(dry_run=True), env={"ONESEC_API_KEY": KEY}).start()
    time.sleep(3)
    process = run("xmrig")
    report(process)
    shown = wait_for(lambda: [r for r in kills(engine, "DRY_RUN") if r["target"] == str(process.pid)], 20)
    time.sleep(2)
    check("PROCESS dry_run", shown and process.poll() is None,
          f"dry_run: true: DRY_RUN records={len(shown or [])}, still running={process.poll() is None}")
    process.kill()


def main():
    with part("M14 setup"):
        build()
        note(f"{sys.platform} {sh('go', 'env', 'GOOS', 'GOARCH').stdout.split()}")
    if sys.platform != "win32":
        with part("M14"):
            monitor()
    with part("PROCESS response"):
        response()
    finish()


if __name__ == "__main__":
    main()
