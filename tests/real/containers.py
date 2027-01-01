"""The container image with Docker Compose, and the Helm chart on a real cluster (kind).

Usage: containers.py compose | kubernetes [image]. It follows the commands of the
README. ONESEC_BIN is only used for `1sec docker`.
"""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from lib import BIN, Engine, check, free_port, run_row, sh, wait

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
COMPOSE = os.path.join(ROOT, "deploy", "docker")
SIGNIN = "<38>Jan  1 10:00:{:02d} web sshd[7]: Failed password for root from 203.0.113.50 port {} ssh2"


class Remote(Engine):
    """An engine that somebody else started."""

    def __init__(self, port, key):
        self.tls, self.host, self.port, self.key = None, "127.0.0.1", port, key

    def healthy(self):
        try:
            return self.api("GET", "/health")[0] == 200
        except OSError:
            return False


def attack(engine):
    """Post one web attack and return whether an alert about it came."""
    event = engine.send({"module": "app", "type": "http_request", "source_ip": "203.0.113.9", "severity": "INFO", "summary": "request",
                         "details": {"method": "GET", "path": "/items", "query": "id=1' UNION SELECT password FROM users--"}})
    return bool(engine.flagged(event, ["injection_shield"], 20))


def guesses(alerts):
    return [a for a in alerts if a.get("module") == "auth_fortress" and "203.0.113.50" in json.dumps(a)]


def errors(log):
    return [line[:300] for line in log.splitlines() if any(w in line for w in ("panic", " ERR ", '"level":"error"', '"level":"fatal"', " FTL "))]


def compose():
    row = "DOCKER"
    key = secrets.token_hex(32)
    env = dict(os.environ)
    dc = lambda *args, **kw: sh("docker", "compose", *args, cwd=COMPOSE, env=env, **kw)
    refused = dc("config", check_exit=False)
    check(row, refused.returncode != 0 and "ONESEC_API_KEY" in refused.stderr, "without a key Compose refuses and says what to do")
    with open(os.path.join(COMPOSE, ".env"), "w") as f:
        f.write(f"ONESEC_API_KEY={key}\n")
    engine = Remote(1780, key)
    try:
        started = time.monotonic()
        dc("up", "-d")
        check(row, wait(engine.healthy, 90, 1), f"image built and engine ready after {time.monotonic() - started:.0f} s")
        check(row, engine.api("GET", "/api/v1/alerts", key="wrong")[0] in (401, 403), "a wrong key reads nothing")
        check(row, attack(engine), "a web attack sent to the API raises an alert")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(20):
                s.sendto(SIGNIN.format(i, 5000 + i).encode(), ("127.0.0.1", 1514))
                time.sleep(0.02)
        check(row, wait(lambda: guesses(engine.alerts()), 20), "password guesses sent by syslog raise an alert that names the address")
        who = dc("exec", "-T", "1sec", "id", "-u").stdout.strip()
        write = dc("exec", "-T", "1sec", "touch", "/etc/x", check_exit=False)
        check(row, who == "1000" and "Read-only" in write.stderr, f"runs as user {who} on a read-only file system")
        for command in (["status"], ["check"]):
            done = dc("exec", "-T", "1sec", "1sec", *command, check_exit=False)
            check(row, done.returncode == 0, f"1sec {command[0]} in the container: exit {done.returncode} {(done.stdout + done.stderr)[-300:] if done.returncode else ''}")
        state = wait(lambda: sh("docker", "inspect", "-f", "{{.State.Health.Status}}", "1sec").stdout.strip() == "healthy", 60, 2)
        check(row, state, "Docker's own health check passes")
        before = len(engine.alerts())
        stop = time.monotonic()
        dc("down")
        stop = time.monotonic() - stop
        check(row, stop < 9.5, f"stops by itself in {stop:.1f} s")
        env["ONESEC_RUST_ENGINE"] = "true"
        sh(BIN, "docker", "up", cwd=ROOT, env=env)
        check(row, wait(engine.healthy, 60, 1) and len(engine.alerts()) >= before, f"{before} alerts are still there in a new container")
        rust = wait(lambda: (lambda s: s if "running" in json.dumps(s).lower() else None)(engine.get("/api/v1/status").get("rust_engine")), 20)
        check(row, rust, f"the Rust part runs beside it: {json.dumps(rust)[:200]}")
        check(row, attack(engine), "alerts come after the restart too")
        bad = errors(dc("logs", "--no-color").stdout)
        check(row, not bad, f"no error in the log {bad[:3]}")
    finally:
        sh(BIN, "docker", "down", cwd=ROOT, env=env, check_exit=False)
        os.remove(os.path.join(COMPOSE, ".env"))


def kubernetes(image="1sec:local"):
    row = "KUBERNETES"
    key = secrets.token_hex(32)
    folder = tempfile.mkdtemp()
    values = os.path.join(folder, "reviewed-image.yaml")
    with open(values, "w") as f:
        json.dump({"image": dict(zip(("repository", "tag"), image.split(":")))}, f)
    chart = os.path.join(ROOT, "deploy", "helm")
    kubectl = lambda *args, **kw: sh("kubectl", *args, **kw)
    helm = lambda *args, **kw: sh("helm", *args, **kw)
    helm("lint", chart)
    check(row, "image" in helm("template", "1sec", chart, check_exit=False).stderr, "the chart refuses to guess an image")
    kubectl("create", "secret", "generic", "1sec-keys", f"--from-literal=ONESEC_API_KEY={key}")
    helm("template", "1sec", chart, "-f", values, "--show-only", "templates/deployment.yaml")
    install = lambda *more: helm("upgrade", "--install", "1sec", chart, "-f", values, "--set", "existingSecret=1sec-keys", *more, "--wait", "--timeout", "150s")
    done = install_or_say(row, install, kubectl)
    check(row, done, "installed with the commands of the README, pod is ready")
    for command in ("status", "check"):
        out = kubectl("exec", "deploy/1sec", "--", "1sec", command, check_exit=False)
        check(row, out.returncode == 0, f"1sec {command} in the pod: exit {out.returncode} {(out.stdout + out.stderr)[-300:] if out.returncode else ''}")

    class Forward:
        """The API of the running pod on this computer."""
        def __enter__(self):
            self.port = free_port()
            self.proc = subprocess.Popen(["kubectl", "port-forward", "deploy/1sec", f"{self.port}:1780"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            engine = Remote(self.port, key)
            if not wait(engine.healthy, 60, 1):
                raise RuntimeError("no answer: " + kubectl("logs", "deploy/1sec", "--tail=40").stdout)
            return engine

        def __exit__(self, *exc):
            self.proc.terminate()
            self.proc.wait(10)

    with Forward() as engine:
        check(row, attack(engine), "a web attack raises an alert")
        before = len(engine.alerts())
    started = time.monotonic()
    kubectl("delete", "pod", "-l", "app.kubernetes.io/name=1sec", "--wait=true")
    gone = time.monotonic() - started
    kubectl("rollout", "status", "deploy/1sec", "--timeout=120s")
    with Forward() as engine:
        check(row, len(engine.alerts()) >= before > 0, f"{before} alerts are still there in a new pod; the old one stopped in {gone:.0f} s")

    install("--set", "syslog.enabled=true")
    kubectl("run", "probe", "--image=alpine:3.24", "--image-pull-policy=IfNotPresent", "--restart=Never", "--", "sleep", "900")
    kubectl("wait", "--for=condition=Ready", "pod/probe", "--timeout=90s")
    probe = lambda script: kubectl("exec", "probe", "--", "sh", "-c", script, check_exit=False)
    live = probe("wget -qO- -T 5 http://1sec:1780/live")
    check(row, live.returncode == 0, f"another pod reaches the service: {live.stdout[:80]}{live.stderr[:160]}")
    plain = probe(f"wget -qO- -T 5 --header 'Authorization: Bearer {key}' http://1sec:1780/api/v1/alerts")
    check(row, plain.returncode != 0 and "40" in plain.stderr, f"the key does not work without TLS from another pod: {plain.stderr.strip()[:120]}")
    address = kubectl("get", "pod", "-l", "app.kubernetes.io/name=1sec", "-o", "jsonpath={.items[0].status.podIP}").stdout
    check(row, probe(f"nc -w 3 -z {address} 1780").returncode == 0 and probe(f"nc -w 3 -z {address} 4222").returncode != 0, "another pod reaches the API and not the event bus")
    lines = "\n".join(SIGNIN.format(i, 5000 + i) for i in range(20))
    sent = probe(f"printf '%s\\n' '{lines}' | nc -w 2 1sec 1514")
    with Forward() as engine:
        check(row, wait(lambda: guesses(engine.alerts()), 20), f"password guesses sent by syslog from another pod raise an alert {sent.stderr[:120]}")
        check(row, len(engine.alerts()) > before, "the alerts of before the upgrade are still there")
    bad = errors(kubectl("logs", "deploy/1sec").stdout)
    check(row, not bad, f"no error in the log {bad[:3]}")
    helm("uninstall", "1sec", "--wait")
    kept = kubectl("get", "pvc", "-o", "name").stdout.split()
    check(row, kept == ["persistentvolumeclaim/1sec-nats"], f"the stored events are kept after removal: {kept}")
    check(row, install_or_say(row, install, kubectl), "installed again on the kept events")
    with Forward() as engine:
        check(row, len(engine.alerts()) > before, "the alerts are there again")


def install_or_say(row, install, kubectl):
    try:
        install()
        return True
    except RuntimeError as error:
        print(str(error)[:1500])
        for args in (["get", "pods", "-o", "wide"], ["describe", "pods"], ["logs", "deploy/1sec", "--tail=60"]):
            print(kubectl(*args, check_exit=False).stdout[-3000:])
        return False


if __name__ == "__main__":
    mode, *rest = sys.argv[1:]
    run_row(mode.upper(), lambda: {"compose": compose, "kubernetes": kubernetes}[mode](*rest))
