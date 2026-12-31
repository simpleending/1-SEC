"""RUNTIME-02: the JSON export file of a real Tetragon."""

import glob
import json
import os
import time

from harness import HOST, Engine, check, fetch, file_lines, main, note, run, sh

ROW = "RUNTIME-02"
VERSION = "v1.8.0"
NAME = f"tetragon-{VERSION}-amd64"
URL = f"https://github.com/cilium/tetragon/releases/download/{VERSION}/{NAME}.tar.gz"
SHA256 = "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59"
# Tetragon's own example policies, from the release tag.
EXAMPLES = "https://raw.githubusercontent.com/cilium/tetragon/03ddc90df27e36c200e2d60c39f22f7a274559c3/examples/tracingpolicy/"
POLICIES = {
    "filename_monitoring.yaml": None,
    "tcp-connect.yaml": None,
    "tcp-connect-only-local-addrs.yaml": None,
}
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


def setting(key, value):
    with open("/etc/tetragon/tetragon.conf.d/" + key, "w") as f:
        f.write(value + "\n")


def raw_download(url, dest):
    run("curl", "-fsSL", "-o", dest, url)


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
    check(f"{ROW} policies", all(p in loaded for p in ("file-monitoring", "connect", "connect-only-local-addrs")),
          "Tetragon's three example policies are loaded")

    engine.quiet(f"{ROW} quiet", 60, ordinary)

    reverse_shell(9)
    shell = engine.expect(f"{ROW} process alert", "exec event of a reverse shell", shell_alert(9))
    if shell:
        a = shell[0]
        meta = a.get("metadata", {})
        check(f"{ROW} process names", bool(meta.get("process_host")),
              f"host={meta.get('process_host')} (runner is {HOST}); program and command in the text: {a['description']}")
    sh("cat /etc/shadow > /dev/null")
    finding = engine.expect(f"{ROW} policy alert", "match of the file-monitoring policy on /etc/shadow",
                            lambda a: policy_alert("file-monitoring")(a) and "Path: /etc/shadow." in a["description"]
                            and "Process: cat." in a["description"])
    if finding:
        text = finding[0]["description"]
        check(f"{ROW} policy names", "Reported by tetragon, not checked by 1-SEC" in text and "Host: " in text, text)
    engine.observed(f"{ROW} report", "tetragon", shell + finding)

    # A policy that stops the program: the example kills curl when it leaves this computer.
    out = sh("curl -s -m 5 http://192.0.2.1/ ; echo exit=$?", ok=False)
    check(f"{ROW} policy kill happened", "exit=137" in out, f"Tetragon's policy killed curl ({out.strip()[-40:]})")
    engine.expect(f"{ROW} kill policy alert", "match of the policy that killed curl",
                  policy_alert("connect-only-local-addrs"), seconds=40)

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
    engine.evidence()

    # Tetragon's newer hook kind: a USDT probe, here on Python's garbage collector.
    python = os.path.realpath("/usr/bin/python3")
    with open("/etc/tetragon/tetragon.tp.d/usdt-python.yaml", "w") as f:
        f.write("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: \"python-gc\"\n"
                f"spec:\n  usdts:\n  - path: \"{python}\"\n    provider: \"python\"\n    name: \"gc__start\"\n")
    before_lines, before_unread = engine.lines(), engine.rows()[0].get("unconfirmed_lines") or 0
    run("systemctl", "restart", "tetragon")
    time.sleep(10)
    run("/usr/bin/python3", "-c", "import gc; gc.collect()")
    time.sleep(10)
    count = sh(f"cat {LOG} | grep -c '\"process_usdt\"' || true").strip()
    check(f"{ROW} usdt exported", int(count or 0) > 0, f"Tetragon wrote {count} process_usdt lines for the policy")
    engine.expect(f"{ROW} usdt policy alert", "match of a USDT tracing policy", policy_alert("python-gc"), seconds=30)
    run("systemctl", "stop", "tetragon")
    engine.settle()
    unread = (engine.rows()[0].get("unconfirmed_lines") or 0) - before_unread
    check(f"{ROW} usdt unread", unread == 0, f"{engine.lines() - before_lines} more lines, {unread} of them not understood")

    sh(f"cd downloads/{NAME} && ./uninstall.sh")
    gone = sh("test -e /usr/local/bin/tetragon || echo gone; systemctl is-active tetragon || true", ok=False)
    check(f"C04 {ROW} removal", "gone" in gone and "inactive" in gone, f"after uninstall.sh: {gone.split()}")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
