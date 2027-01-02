"""Programs that hide on Linux, started for real and harmless.

A program that is added to a running container, a container that writes the crash
hook of the host, a program from memory without a file, and a program whose
entry in /proc is covered. Beside each one the ordinary case that stays quiet.

Runs as root on a throwaway GitHub machine only. Needs docker, ONESEC_BIN and
IMAGE, a pinned Alpine image.
"""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from lib import Engine, check, run_row, sh, wait

MODULE = "runtime_watcher"
HOOK = "/proc/sys/kernel/core_pattern"


def short(alerts):
    return [(a["type"], a["severity"], a["title"], a["description"][:300]) for a in alerts]


def ids(engine):
    return {a["id"] for a in engine.alerts(MODULE)}


def since(engine, known):
    """Alerts after known. The covered program has its own check."""
    return [a for a in engine.alerts(MODULE) if a["id"] not in known and a["type"] != "hidden_process"]


def new(engine, known):
    wait(lambda: since(engine, known), 20)
    time.sleep(6)  # a second alert about the same thing would come now
    return since(engine, known)


def body():
    work = tempfile.mkdtemp(prefix="programs-")
    box, image = "onesec-" + secrets.token_hex(4), os.environ["IMAGE"]
    sh("docker", "run", "-d", "--name", box, image, "sleep", "900")
    with open(HOOK) as f:
        hook = f.read()
    hidden = subprocess.Popen(["/usr/bin/sleep", "900"])
    covered, memory = f"/proc/{hidden.pid}", None
    empty = os.path.join(work, "empty")
    os.mkdir(empty)
    try:
        with Engine({MODULE: {"process_monitor": True, "realtime_enabled": False, "autostart_watch": False}}) as engine:
            time.sleep(5)
            sh("mount", "--bind", empty, covered)
            check("ps does not show the covered program", str(hidden.pid) not in sh("ps", "-eo", "pid=", check_exit=False).stdout.split() and hidden.poll() is None, f"process {hidden.pid}")

            known = ids(engine)
            sh("docker", "exec", box, "sleep", "3")
            sh("docker", "exec", box, "ls", "/")
            time.sleep(5)
            check("programs of the image stay quiet", not since(engine, known), short(since(engine, known)))

            added = os.path.join(work, "busybox-added")
            sh("docker", "cp", "-L", box + ":/bin/busybox", added)
            with open(added, "ab") as f:
                f.write(secrets.token_bytes(32))
            sh("docker", "cp", added, box + ":/usr/local/bin/busybox-added")
            sh("docker", "exec", box, "/usr/local/bin/busybox-added", "sleep", "3")
            found = new(engine, known)
            check("a program that was added to a container gives one alert",
                  len(found) == 1 and found[0]["type"] == "container_new_program" and "busybox-added" in found[0]["description"], short(found))

            known = ids(engine)
            # The command reaches the shell inside by its input, as from an attacker who is in there.
            sh("docker", "run", "--rm", "-i", "--privileged", image, "sh", input=f"""sh -c "echo '|/tmp/onesec-nothing %P' > {HOOK}"\nsleep 2\n""")
            with open(HOOK) as f:
                now = f.read()
            with open(HOOK, "w") as f:
                f.write(hook)
            found = new(engine, known)
            check("a container that changes the crash hook of the host gives one alert",
                  "onesec-nothing" in now and len(found) == 1 and found[0]["type"] == "container_escape", f"the hook was {now!r}; {short(found)}")

            known = ids(engine)
            control = subprocess.Popen(["/usr/bin/sleep", "8"])
            fd = os.memfd_create("onesec")
            with open("/usr/bin/sleep", "rb") as f:
                os.write(fd, f.read())
            memory = subprocess.Popen([f"/proc/self/fd/{fd}", "8"], pass_fds=[fd])
            time.sleep(1)
            real = os.readlink(f"/proc/{memory.pid}/exe")
            found = new(engine, known)
            os.close(fd)
            check("a program from memory gives one alert",
                  "memfd:" in real and len(found) == 1 and found[0]["type"] == "exec_transient_path" and (found[0].get("metadata") or {}).get("process_id") == str(memory.pid),
                  f"Linux says {real}, process {memory.pid}, beside {control.pid}; {short(found)}")
            control.wait(20)

            # The first search comes a minute after the start.
            wait(lambda: engine.evidence(MODULE)["process_monitor"]["hidden_programs"]["passes"], 90, 1)
            time.sleep(4)
            found = engine.alerts(MODULE, "hidden_process")
            check("the covered program gives one alert with its number",
                  len(found) == 1 and found[0]["severity"] == "HIGH" and f" {hidden.pid} (" in found[0]["description"], short(found))
            print(engine.evidence(MODULE)["process_monitor"], flush=True)
    finally:
        sh("umount", covered, check_exit=False)
        with open(HOOK, "w") as f:
            f.write(hook)
        for p in (hidden, memory):
            if p:
                p.kill()
                p.wait(10)
        sh("docker", "rm", "-f", box, check_exit=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() != 0:
        sys.exit("This test changes the real system. It runs as root on a throwaway GitHub machine only.")
    run_row("programs", body)
