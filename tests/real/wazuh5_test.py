"""RUNTIME-04: Wazuh 5.x is not supported: it writes no alerts.json, and the documentation says so."""

import glob
import os
import secrets
import time

from harness import check, fetch, main, note, raw, run, sh

ROW = "RUNTIME-04 wazuh-5"
VERSION = "5.0.0"
URL = f"https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-manager/wazuh-manager_{VERSION}_amd64.deb"
SHA256 = "ab45701c2f302cb61a71d121bb53056f9571b6f1d3d184fd733d1e4e4999a114"
HOME = "/var/wazuh-manager"
# The file output that Wazuh's engine documentation describes, off by default.
OUTPUT = "/etc/wazuh-manager/outputs/default/file-output-integrations.yml"
DOCS = "docs/connect-your-systems.md"


def files():
    return sorted(p for p in glob.glob(f"{HOME}/logs/**/*", recursive=True) if os.path.isfile(p))


def activity(seconds):
    for _ in range(seconds // 5):
        sh("sudo -u nobody true", ok=False)
        time.sleep(5)


def test():
    os.makedirs("downloads", exist_ok=True)
    deb = fetch(URL, "downloads/wazuh5.deb", SHA256)
    # The manager refuses to start without a password for its indexer; there is
    # no indexer here, so any value does.
    os.makedirs("/etc/wazuh-manager", exist_ok=True)
    with open("/etc/wazuh-manager/local.env", "w") as f:
        f.write(f"WAZUH_INDEXER_MANAGER_PASSWORD=Aa1.{secrets.token_hex(10)}\n")
    os.chmod("/etc/wazuh-manager/local.env", 0o600)
    # A throwaway authority in place of the one the indexer's installer makes,
    # staged before the install so the package issues its certificates from it.
    sh("cd /etc/wazuh-manager && mkdir -p ca certs && openssl req -x509 -newkey rsa:2048 -nodes -days 2 "
       "-subj /CN=onesec-test-ca -keyout ca/root-ca.key -out ca/root-ca.pem 2>/dev/null && "
       "cp ca/root-ca.pem certs/indexer-ca.pem && chmod 700 ca && chmod 600 local.env ca/root-ca.key")
    run("dpkg", "-i", deb, timeout=900)
    sh("chgrp wazuh-manager /etc/wazuh-manager/certs/indexer-ca.pem; chmod 640 /etc/wazuh-manager/certs/indexer-ca.pem")
    run("systemctl", "daemon-reload")
    sh("systemctl start wazuh-manager", ok=False, timeout=900)
    state = sh("systemctl is-active wazuh-manager", ok=False).strip()
    if state != "active":
        note(sh("journalctl -u wazuh-manager --no-pager | tail -30", ok=False))
    check(f"C04 {ROW} install", state == "active", f"dpkg -i of the official package, service is {state}")

    activity(60)
    default = files()
    note(f"a default {VERSION} manager: files under {HOME}/logs: {default}")
    note(f"alerts.json among them: {any(os.path.basename(p) == 'alerts.json' for p in default)}")

    note(sh("ls -R /etc/wazuh-manager/outputs; cat " + OUTPUT, ok=False))
    with open(OUTPUT) as f:
        text = f.read()
    with open(OUTPUT, "w") as f:
        f.write(text.replace("enabled: false", "enabled: true"))
    sh("systemctl restart wazuh-manager", ok=False, timeout=900)
    note("service after turning the file output on: " + sh("systemctl is-active wazuh-manager", ok=False).strip())
    activity(90)
    written = [p for p in files() if "wazuh-events" in p and os.path.getsize(p)]
    note(f"event files after turning the file output on: {written}")
    if written:
        raw("an event Wazuh 5 wrote", written, "{")
    else:
        note(sh(f"grep -iE 'enabled output|CM::Sync|space|policy|indexer.*(fail|error|unavail)' "
                f"{HOME}/logs/wazuh-manager.log | cut -c1-300 | sort -u -k4 | head -15", ok=False))

    with open(DOCS, encoding="utf-8") as f:
        row = next((line for line in f if line.startswith("| `wazuh` |")), "no row for wazuh").strip()
    no_file = state == "active" and not any(os.path.basename(p) == "alerts.json" for p in default + files())
    told = "4.x" in row and "Wazuh 5" in row and "cannot be read" in row
    check(f"{ROW} known limit", no_file and told,
          f"NOT SUPPORTED: the running {VERSION} manager writes no alerts.json ({no_file}) and the documentation "
          f"says that it cannot be read ({told}): {row}")


main(test)
