"""RUNTIME-01: a real Falco (modern eBPF) with json_output and file_output."""

import json
import os
import time

from harness import HOST, Engine, check, fetch, file_lines, main, note, run, sh

ROW = "RUNTIME-01"
VERSION = "0.45.2"
URL = f"https://download.falco.org/packages/deb/stable/falco-{VERSION}-x86_64.deb"
SHA256 = "cc237bf34e0886e1735bb4eb576b0a20a880f3afe158412522118f49fd260eb1"
LOG = "/var/log/falco_events.json"
SERVICE = "falco-modern-bpf.service"
# The documented settings; everything else is the package default.
SETTINGS = f"""json_output: true
file_output:
  enabled: true
  keep_alive: false
  filename: {LOG}
"""
IMAGE = "alpine:3.21"


def finding(rule, program=None):
    def match(a):
        return (a["title"] == "Rule Match From Another Security Tool" and f"Rule: {rule}." in a["description"]
                and (program is None or f"Process: {program}." in a["description"]))
    return match


def ordinary():
    sh("ls -la /usr/bin > /dev/null; git --version; df -h > /dev/null; id; docker ps > /dev/null; "
       f"docker run --rm {IMAGE} sh -c 'ls / > /dev/null'", ok=False)


def test():
    os.makedirs("downloads", exist_ok=True)
    deb = fetch(URL, "downloads/falco.deb", SHA256)
    env = dict(os.environ, FALCO_FRONTEND="noninteractive", FALCO_DRIVER_CHOICE="modern_ebpf", FALCOCTL_ENABLED="no")
    run("dpkg", "-i", deb, env=env)
    version = run("falco", "--version")
    check(f"C04 {ROW} install", VERSION in version, f"dpkg -i of the official package: {version.splitlines()[0:2]}")
    os.makedirs("/etc/falco/config.d", exist_ok=True)
    with open("/etc/falco/config.d/zz-output.yaml", "w") as f:
        f.write(SETTINGS)
    sh(f"systemctl stop {SERVICE}; rm -f {LOG}*", ok=False)
    run("docker", "pull", "-q", IMAGE)

    engine = Engine([("falco", LOG)]).start()
    run("systemctl", "start", SERVICE)
    time.sleep(10)
    state = run("systemctl", "is-active", SERVICE, ok=False).strip()
    if state != "active":
        note(sh(f"journalctl -u {SERVICE} --no-pager | tail -40", ok=False))
    check(f"{ROW} running", state == "active", f"{SERVICE} is {state} with the modern eBPF probe")
    sh("cat /etc/hostname > /dev/null")
    sh("cat /etc/shadow > /dev/null")
    time.sleep(3)
    engine.wait_open()

    engine.quiet(f"{ROW} quiet", 75, ordinary)

    sh("cat /etc/shadow > /dev/null")
    first = engine.expect(f"{ROW} alert", "root reads /etc/shadow", finding("Read sensitive file untrusted", "cat"))
    if first:
        a = first[0]
        text = a["description"]
        check(f"{ROW} names", all(part in text for part in ("Reported by falco, not checked by 1-SEC", f"Host: {HOST}.",
                                                            "Process: cat.", "Path: /etc/shadow.", "Level: Warning."))
              and a["severity"] == "MEDIUM", text)
    # A new program written and run inside a container.
    sh(f"docker run --rm {IMAGE} sh -c 'cp /bin/busybox /tmp/newtool && /tmp/newtool true'", ok=False)
    dropped = engine.expect(f"{ROW} container alert", "new program run inside a container",
                            finding("Drop and execute new binary in container"))
    if dropped:
        check(f"{ROW} critical level", dropped[0]["severity"] == "CRITICAL" and "newtool" in dropped[0]["description"],
              f"Falco Critical became {dropped[0]['severity']}: {dropped[0]['description']}")
    engine.observed(f"{ROW} report", "falco", first + dropped)

    # Rotation: rename, then SIGUSR1, which makes Falco reopen its outputs.
    with open("/etc/logrotate.d/falco-test", "w") as f:
        f.write(f"{LOG} {{\n  su root root\n  rotate 10\n  missingok\n  create 0600 root root\n"
                f"  sharedscripts\n  postrotate\n    pkill -USR1 -x falco || true\n  endscript\n}}\n")
    run("logrotate", "-f", "/etc/logrotate.d/falco-test")
    time.sleep(5)
    sh("head -c1 /etc/shadow > /dev/null")
    if not engine.expect(f"{ROW} after rotation", "read by head after logrotate",
                         finding("Read sensitive file untrusted", "head")):
        note(sh(f"ls -li {LOG}*; grep -c . {LOG}*; grep -o 'head -c1' {LOG}*; lsof -c falco | grep falco_events", ok=False))

    run("systemctl", "restart", SERVICE)
    time.sleep(10)
    sh("tail -c1 /etc/shadow > /dev/null")
    engine.expect(f"{ROW} after restart", "read by tail after a Falco restart", finding("Read sensitive file untrusted", "tail"))
    time.sleep(5)

    run("systemctl", "stop", SERVICE)
    engine.settle()
    sample = sh(f"cat {LOG}.1 {LOG} 2>/dev/null | head -1")
    note("sample line: " + sample[:900])
    note("top-level fields: " + str(sorted(json.loads(sample.strip().splitlines()[-1]))))
    for path in (LOG + ".1", LOG):
        for line in open(path):
            r = json.loads(line)
            f = r.get("output_fields", {})
            note(f"{r['time'][11:19]} {r['priority']}: {r['rule']} | proc.name={f.get('proc.name')} cmdline={f.get('proc.cmdline')!r}")
    note("alerts: " + json.dumps([a["description"].split("Command:")[-1].strip() + " | " + a["severity"] for a in engine.alerts()]))
    engine.account(ROW, file_lines(LOG + "*"))
    engine.evidence()

    sh("rm -f /etc/logrotate.d/falco-test")
    run("apt-get", "remove", "--purge", "-y", "falco", env=env)
    gone = sh(f"command -v falco || echo gone; systemctl is-active {SERVICE} || true", ok=False)
    check(f"C04 {ROW} removal", "gone" in gone and "inactive" in gone, f"after apt-get remove --purge: {gone.split()}")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
