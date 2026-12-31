"""RUNTIME-04: alerts.json of a real Wazuh manager (the 4.x line)."""

import glob
import json
import os
import subprocess
import time

from harness import HOST, Engine, check, fetch, file_lines, main, note, run, sh

ROW = "RUNTIME-04"
VERSION = "4.14.12-1"
URL = f"https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-manager/wazuh-manager_{VERSION}_amd64.deb"
SHA256 = "119c2fdba1bd4f7618f61cee1e6ee4681c9527a5c52016a03d23b84b8440d3fd"
CONF = "/var/ossec/etc/ossec.conf"
LOG = "/var/ossec/logs/alerts/alerts.json"
DATED = "/var/ossec/logs/alerts/*/*/ossec-alerts-*.json*"
WATCHED = "/opt/onesec-watched"
# Documented settings: watch a folder in real time, and rotate alerts.json by size.
EXTRA = f"""
<ossec_config>
  <global>
    <max_output_size>1000000</max_output_size>
  </global>
  <syscheck>
    <directories realtime="yes">{WATCHED}</directories>
  </syscheck>
</ossec_config>
"""


def guesses(user, times):
    """Real failed password sign-ins against the real sshd."""
    with open("/tmp/askpass", "w") as f:
        f.write("#!/bin/sh\necho wrong-password\n")
    os.chmod("/tmp/askpass", 0o755)
    env = dict(os.environ, SSH_ASKPASS="/tmp/askpass", SSH_ASKPASS_REQUIRE="force")
    for _ in range(times):
        subprocess.run(["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=3",
                        f"{user}@127.0.0.1", "true"], env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=60)


def raw_alerts():
    for path in sorted(glob.glob(DATED)):
        for line in open(path, errors="replace"):
            yield json.loads(line)


def finding(contains):
    return lambda a: a["title"] == "Rule Match From Another Security Tool" and contains in a["description"]


def change(path, text):
    with open(path, "a") as f:
        f.write(text + "\n")


def written(name):
    """Waits until Wazuh itself has written a changed-file alert about this file."""
    for _ in range(60):
        if any(a["rule"]["description"].startswith("Integrity checksum changed")
               and a.get("syscheck", {}).get("path") == f"{WATCHED}/{name}" for a in raw_alerts()):
            return True
        time.sleep(5)
    return False


def ordinary():
    sh("ls -la /usr/bin > /dev/null; git --version; df -h > /dev/null; sudo true; id", ok=False)


def rules_seen(since):
    seen = {}
    for alert in list(raw_alerts())[since:]:
        key = f"{alert['rule']['id']} level {alert['rule']['level']} {alert['rule']['description']}"
        seen[key] = seen.get(key, 0) + 1
    return seen


def test():
    os.makedirs("downloads", exist_ok=True)
    deb = fetch(URL, "downloads/wazuh.deb", SHA256)
    run("dpkg", "-i", deb, timeout=900)
    with open(CONF, "a") as f:
        f.write(EXTRA)
    # Wazuh's documented override file; by default it rotates at most every 10 minutes.
    with open("/var/ossec/etc/local_internal_options.conf", "a") as f:
        f.write("analysisd.min_rotate_interval=10\n")
    os.makedirs(WATCHED, exist_ok=True)
    change(WATCHED + "/settings.conf", "start")
    sh("printf 'PasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/00-onesec-test.conf; systemctl restart ssh")
    run("systemctl", "daemon-reload")
    run("systemctl", "start", "wazuh-manager", timeout=900)
    run("systemctl", "stop", "wazuh-manager")
    control = run("/var/ossec/bin/wazuh-control", "info", ok=False)
    check(f"C04 {ROW} install", "4.14.12" in control, f"dpkg -i and systemctl start of the official package: {control.split()}")
    sh(f"rm -rf /var/ossec/logs/alerts/{LOG.rsplit('/', 1)[1]} /var/ossec/logs/alerts/2*")

    engine = Engine([("wazuh", LOG)]).start()
    run("systemctl", "start", "wazuh-manager", timeout=900)
    engine.wait_open(seconds=90)
    time.sleep(90)  # first file scan and configuration assessment

    before = len(list(raw_alerts()))
    engine.quiet(f"{ROW} quiet", 60, ordinary)
    note(f"Wazuh rules during the quiet period: {rules_seen(before)}")

    change(WATCHED + "/settings.conf", "changed once")
    fim = engine.expect(f"{ROW} file alert", "changed file in a watched folder",
                        lambda a: finding("Rule: Integrity checksum changed.")(a) and "settings.conf" in a["description"])
    before = len(list(raw_alerts()))
    guesses("onesec-nobody", 5)
    time.sleep(15)
    seen = rules_seen(before)
    note(f"Wazuh rules for the failed sign-ins: {seen}")
    # Wazuh's own rules decide the level; only MEDIUM and up (level 7) becomes an alert.
    strong = [k for k in seen if "sshd" in k and int(k.split(" level ")[1].split()[0]) >= 7]
    check(f"{ROW} sign-in rule", bool(strong), f"Wazuh raised these sshd rules of level 7 or more: {strong}")
    brute = engine.expect(f"{ROW} sign-in alert", "failed sshd sign-ins",
                          lambda a: a["title"] == "Rule Match From Another Security Tool" and "Rule: sshd" in a["description"])
    if fim:
        text = fim[0]["description"]
        check(f"{ROW} names", all(p in text for p in ("Reported by wazuh, not checked by 1-SEC", f"Host: {HOST}.",
                                                       f"Path: {WATCHED}/settings.conf.", "Level: 7."))
              and fim[0]["severity"] == "MEDIUM", text)
    engine.observed(f"{ROW} report", "wazuh", fim + brute)

    # Rotation by size: enough real file events to pass 1 MB.
    for i in range(1800):
        change(f"{WATCHED}/many-{i}", "x")
    for _ in range(24):
        time.sleep(5)
        rotated = sorted(glob.glob(DATED))
        if len(rotated) > 1:
            break
        change(f"{WATCHED}/many-0", "again")
    check(f"{ROW} rotated", len(rotated) > 1, f"alert files: {rotated}")
    change(WATCHED + "/settings.conf", "changed after rotation")
    change(WATCHED + "/second.conf", "start")
    time.sleep(10)
    change(WATCHED + "/second.conf", "changed after rotation")
    note(f"Wazuh wrote the change of second.conf: {written('second.conf')}")
    engine.expect(f"{ROW} after rotation", "change after Wazuh rotated alerts.json",
                  lambda a: finding("Integrity checksum changed")(a) and "second.conf" in a["description"])

    run("systemctl", "restart", "wazuh-manager", timeout=900)
    time.sleep(60)
    change(WATCHED + "/third.conf", "start")
    time.sleep(10)
    change(WATCHED + "/third.conf", "changed after restart")
    note(f"Wazuh wrote the change of third.conf: {written('third.conf')}")
    engine.expect(f"{ROW} after restart", "change after a manager restart",
                  lambda a: finding("Integrity checksum changed")(a) and "third.conf" in a["description"])
    time.sleep(10)

    run("systemctl", "stop", "wazuh-manager", timeout=900)
    engine.settle()
    note("fields of one alert: " + str(sorted(next(raw_alerts()))))
    engine.account(ROW, file_lines(DATED))
    engine.evidence()

    run("apt-get", "remove", "--purge", "-y", "wazuh-manager", timeout=900)
    gone = sh("test -e /var/ossec/bin/wazuh-control || echo gone; systemctl is-active wazuh-manager || true", ok=False)
    check(f"C04 {ROW} removal", "gone" in gone and "active" != gone.split()[-1], f"after apt-get remove --purge: {gone.split()}")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
