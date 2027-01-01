"""RUNTIME-02: the JSON export file of a real Tetragon."""

import collections
import glob
import gzip
import json
import os
import subprocess
import time

from harness import HOST, Engine, check, fetch, file_lines, main, note, raw, run, sh

ROW = "RUNTIME-02"
VERSION = "v1.8.0"
NAME = f"tetragon-{VERSION}-amd64"
URL = f"https://github.com/cilium/tetragon/releases/download/{VERSION}/{NAME}.tar.gz"
SHA256 = "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59"
# Tetragon's own example policies, from the release tag.
EXAMPLES = "https://raw.githubusercontent.com/cilium/tetragon/a5a667837d4b1ecd9018797994bb4e39b98702e1/examples/tracingpolicy/"
POLICIES = ("filename_monitoring.yaml", "tcp-connect-only-local-addrs.yaml")
# This one reports every TCP send, so it gets a part of its own.
SENDS = "tcp-connect.yaml"
LOG = "/var/log/tetragon/tetragon.log"
ALL_LOGS = "/var/log/tetragon/tetragon*.log*"


def reverse_shell(port):
    # Connects to a closed port on this computer, so nothing happens.
    sh(f"bash -c 'bash -i >& /dev/tcp/127.0.0.1/{port} 0>&1'", ok=False)


def shell_alert(port):
    return lambda a: a["title"] == "Reverse Shell Detected" and f"/dev/tcp/127.0.0.1/{port}" in a["description"]


def policy_alert(policy):
    def match(a):
        return a["title"] == "Rule Match From Another Security Tool" and f"Rule: {policy}." in a["description"]
    return match


def ordinary():
    sh("ls -la /usr/bin > /dev/null; git --version; df -h > /dev/null; id; curl -s http://127.0.0.1:9 || true", ok=False)
    sh("systemctl restart cron", ok=False)  # a service start, as after any update


def setting(key, value):
    with open("/etc/tetragon/tetragon.conf.d/" + key, "w") as f:
        f.write(value + "\n")


def raw_download(url, dest):
    run("curl", "-fsSL", "-o", dest, url)


def wipe_and_start():
    sh("rm -rf /var/log/tetragon/*", ok=False)
    run("systemctl", "start", "tetragon")


def sends_policy(engine):
    """Tetragon's example that reports every TCP send, during 30 quiet seconds."""
    raw_download(EXAMPLES + SENDS, "/etc/tetragon/tetragon.tp.d/" + SENDS)
    before = engine.lines()
    wipe_and_start()
    for _ in range(6):
        sh("curl -s -m 2 http://127.0.0.1:9 || true", ok=False)  # ordinary traffic beside the engine's
        time.sleep(5)
    run("systemctl", "stop", "tetragon")
    engine.settle()
    total, own, hooks = 0, 0, collections.Counter()
    for path in glob.glob(ALL_LOGS):
        with (gzip.open if path.endswith(".gz") else open)(path, "rt", errors="replace") as f:
            for line in f:
                event = json.loads(line).get("process_kprobe")
                total += 1
                if event:
                    binary = os.path.basename(event["process"].get("binary", ""))
                    hooks[(event.get("function_name"), binary)] += 1
                    own += binary == "1sec"
    note(f"events by kernel function and program: {hooks.most_common(6)}")
    if not check(f"{ROW} own traffic", total > 0 and own < total / 2,
                 f"with Tetragon's tcp-connect example, {own} of {total} events in 30 quiet seconds "
                 "are 1-SEC's own connections"):
        raw("1-SEC sending on its own connection", [ALL_LOGS], '"process_kprobe"', "tcp_sendmsg", '/1sec"')
    counted, written = engine.lines() - before, file_lines(ALL_LOGS)
    check(f"{ROW} lines with the send policy", written > 0 and counted == written,
          f"Tetragon wrote {written} lines, the engine counted {counted}")
    os.remove("/etc/tetragon/tetragon.tp.d/" + SENDS)


WARNING = "the log was replaced several times before it could be read"


def burst(engine, reads=100000):
    """A busy moment: one program reads a watched file many times. Returns what was written and counted."""
    # Tetragon is stopped here: everything in the files from now on is new.
    before, reported = engine.lines(), engine.status()["file_readers"]["unfinished_at_boundary"]
    with open(engine.log, "rb") as f:
        logged = len(f.read())
    wipe_and_start()
    time.sleep(10)
    engine.settle()
    started = time.time()
    run("/usr/bin/python3", "-c", f"import os\nfor i in range({reads}):\n f = os.open('/etc/passwd', 0); os.read(f, 16); os.close(f)")
    took = time.time() - started
    time.sleep(20)
    run("systemctl", "stop", "tetragon")
    engine.settle(quiet=20, seconds=600)
    counted, written = engine.lines() - before, file_lines(ALL_LOGS)
    reported = engine.status()["file_readers"]["unfinished_at_boundary"] - reported
    with open(engine.log, "rb") as f:
        f.seek(logged)
        warnings = [line for line in f.read().decode("utf-8", "replace").splitlines() if WARNING in line]
    for line in warnings[:3]:
        note(line[:300])
    per_file = []
    for path in glob.glob(ALL_LOGS):
        with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
            per_file.append(sum(1 for _ in f))
    seen = (f"{reads} file reads in {took:.0f}s, Tetragon wrote {written} lines into {len(per_file)} files, the engine "
            f"counted {counted}; {len(warnings)} warnings, {reported} files counted in unfinished_at_boundary")
    return written, counted, reported, warnings, max(per_file, default=0), seen


def load(engine):
    """Every line is counted, or the engine says that it missed files."""
    written, counted, reported, warnings, largest, seen = burst(engine)
    # The count of missed files must be large enough to hold every missing line.
    told = bool(warnings) and reported > 0 and written - counted <= reported * largest
    check(f"{ROW} lines under load", written > 0 and (counted == written and not reported or counted < written and told),
          ("every line counted: " if counted == written else "lines missed, and reported: " if told else
           "lines missed without a full report: ") + seen)
    # What the documentation advises for a busy Tetragon.
    setting("export-file-max-size-mb", "200")
    written, counted, reported, warnings, largest, seen = burst(engine)
    check(f"{ROW} lines under load with 200 MB files", written > 0 and counted == written and not reported and not warnings,
          seen)
    engine.healthy(f"{ROW} engine after load")


def usdt_policy(engine):
    """Tetragon's newer hook kind: a USDT probe, in a program built here."""
    sh("apt-get install -y systemtap-sdt-dev gcc > /dev/null || (apt-get update && apt-get install -y systemtap-sdt-dev gcc) > /dev/null")
    probe = os.path.abspath("downloads/onesec-usdt")
    with open(probe + ".c", "w") as f:
        f.write("#include <sys/sdt.h>\nint main(void) { STAP_PROBE(onesec, ready); return 0; }\n")
    run("gcc", "-O0", "-o", probe, probe + ".c")
    with open("/etc/tetragon/tetragon.tp.d/usdt.yaml", "w") as f:
        f.write('apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: "onesec-usdt"\n'
                f'spec:\n  usdts:\n  - path: "{probe}"\n    provider: "onesec"\n    name: "ready"\n')
    before_lines, before_unread = engine.lines(), engine.rows()[0].get("unconfirmed_lines") or 0
    wipe_and_start()
    time.sleep(10)
    note(run("tetra", "tracingpolicy", "list", ok=False))
    run(probe)
    time.sleep(5)
    count = int(sh(f"cat {LOG} | grep -c '\"process_usdt\"' || true").strip() or 0)
    check(f"{ROW} usdt exported", count > 0, f"Tetragon wrote {count} process_usdt lines for the policy")
    if not count:
        note(sh("journalctl -u tetragon --no-pager | grep -iE 'usdt|level=(warn|error)' | tail -8", ok=False))
    if not engine.expect(f"{ROW} usdt policy alert", "match of a USDT tracing policy", policy_alert("onesec-usdt"), seconds=30):
        raw("the USDT match", [ALL_LOGS], '"process_usdt"')
    run("systemctl", "stop", "tetragon")
    engine.settle()
    unread = (engine.rows()[0].get("unconfirmed_lines") or 0) - before_unread
    kinds = collections.Counter()
    for path in glob.glob(ALL_LOGS):
        with (gzip.open if path.endswith(".gz") else open)(path, "rt", errors="replace") as f:
            kinds.update(next((k for k in json.loads(line) if k not in ("node_name", "time")), "?") for line in f)
    if not check(f"{ROW} usdt unread", unread == 0, f"{engine.lines() - before_lines} more lines, {unread} of them not "
                 f"understood; Tetragon wrote {dict(kinds)}"):
        raw("the kind of line the reader does not know", [ALL_LOGS], '"process_usdt"')


def test():
    os.makedirs("downloads", exist_ok=True)
    archive = fetch(URL, "downloads/tetragon.tar.gz", SHA256)
    run("tar", "-xzf", archive, "-C", "downloads")
    sh(f"cd downloads/{NAME} && ./install.sh")
    version = sh("tetra version || tetragon --version", ok=False).strip()
    check(f"C04 {ROW} install", sh("systemctl is-active tetragon", ok=False).strip() == "active",
          f"install.sh of the official package leaves the service running: {version[:200]}")
    sh("systemctl stop tetragon")
    os.makedirs("/etc/tetragon/tetragon.tp.d", exist_ok=True)
    os.makedirs("/etc/tetragon/tetragon.conf.d", exist_ok=True)
    for name in POLICIES:
        raw_download(EXAMPLES + name, "/etc/tetragon/tetragon.tp.d/" + name)
    setting("export-file-rotation-interval", "45s")
    setting("export-file-max-backups", "100")
    sh("rm -rf /var/log/tetragon/*", ok=False)

    engine = Engine([("tetragon", LOG)]).start()
    run("systemctl", "start", "tetragon")
    time.sleep(10)
    engine.wait_open()
    loaded = run("tetra", "tracingpolicy", "list", ok=False)
    note(loaded)
    check(f"{ROW} policies", all(p in loaded for p in ("file-monitoring", "connect-only-local-addrs")),
          "Tetragon's file-monitoring and local-addresses example policies are loaded")

    if not engine.quiet(f"{ROW} quiet", 60, ordinary):
        raw("systemd starting a service", [ALL_LOGS], '"process_exec"', "--deserialize")

    reverse_shell(9)
    shell = engine.expect(f"{ROW} process alert", "exec event of a reverse shell", shell_alert(9))
    if shell:
        a = shell[0]
        meta = a.get("metadata", {})
        check(f"{ROW} process names", bool(meta.get("process_host")),
              f"host={meta.get('process_host')} (runner is {HOST}); program and command in the text: {a['description']}")
    # A MEDIUM rule of another tool raises at most 10 alerts a minute, and the
    # quiet period's work used them: wait for the next minute. Services of the
    # machine can use them up again, so the read comes back a few times.
    time.sleep(65)
    reads = subprocess.Popen(["sh", "-c", "for i in 1 2 3 4 5 6; do cat /etc/shadow > /dev/null; sleep 13; done"])
    finding = engine.expect(f"{ROW} policy alert", "match of the file-monitoring policy on /etc/shadow",
                            lambda a: policy_alert("file-monitoring")(a) and "Path: /etc/shadow." in a["description"]
                            and "Process: cat." in a["description"])
    reads.kill()
    reads.wait()
    if finding:
        text = finding[0]["description"]
        check(f"{ROW} policy names", "Reported by tetragon, not checked by 1-SEC" in text and "Host: " in text, text)
    engine.observed(f"{ROW} report", "tetragon", shell + finding)

    # A policy that stops the program: the example kills curl when it leaves this computer.
    out = sh("curl -s -m 5 http://192.0.2.1/ ; echo exit=$?", ok=False)
    check(f"{ROW} policy kill happened", "exit=137" in out, f"Tetragon's policy killed curl ({out.strip()[-40:]})")
    if not engine.expect(f"{ROW} kill policy alert", "match of the policy that killed curl",
                         policy_alert("connect-only-local-addrs"), seconds=40):
        raw("the call the policy killed", [ALL_LOGS], '"process_kprobe"', "connect-only-local-addrs", "KPROBE_ACTION_SIGKILL")

    time.sleep(50)  # past a rotation
    rotated = sorted(glob.glob(ALL_LOGS))
    check(f"{ROW} rotated", len(rotated) > 1, f"export files after the rotation interval: {rotated}")
    reverse_shell(10)
    engine.expect(f"{ROW} after rotation", "reverse shell after Tetragon rotated its file", shell_alert(10))

    run("systemctl", "restart", "tetragon")
    time.sleep(10)
    reverse_shell(11)
    engine.expect(f"{ROW} after restart", "reverse shell after a Tetragon restart", shell_alert(11))
    time.sleep(5)

    run("systemctl", "stop", "tetragon")
    engine.settle()
    kinds = {}
    for path in glob.glob(ALL_LOGS):
        if not path.endswith(".gz"):
            for line in open(path, errors="replace"):
                key = next((k for k in json.loads(line) if k not in ("node_name", "time")), "?")
                kinds[key] = kinds.get(key, 0) + 1
    note(f"event kinds in the export: {kinds}")
    engine.account(ROW, file_lines(ALL_LOGS))
    for alert in [a for a in engine.alerts() if a["severity"] == "HIGH"][:3]:
        note(f"also raised during the test: {alert['title']}: {alert['description'][:300]}")
    engine.evidence()

    sends_policy(engine)
    usdt_policy(engine)
    load(engine)

    sh(f"cd downloads/{NAME} && ./uninstall.sh")
    gone = sh("test -e /usr/local/bin/tetragon || echo gone; systemctl is-active tetragon || true", ok=False)
    check(f"C04 {ROW} removal", "gone" in gone and "inactive" in gone, f"after uninstall.sh: {gone.split()}")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
