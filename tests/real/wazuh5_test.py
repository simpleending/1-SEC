"""RUNTIME-04: does the current Wazuh manager (5.x) still write an alerts.json?"""

import glob
import os
import secrets
import time

from harness import Engine, check, fetch, main, note, run, sh

ROW = "RUNTIME-04 wazuh-5"
VERSION = "5.0.0"
URL = f"https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-manager/wazuh-manager_{VERSION}_amd64.deb"
SHA256 = "ab45701c2f302cb61a71d121bb53056f9571b6f1d3d184fd733d1e4e4999a114"
HOME = "/var/wazuh-manager"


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
        note(sh("journalctl -u wazuh-manager --no-pager | tail -30; tail -30 /var/wazuh-manager/logs/wazuh-manager.log", ok=False))
    check(f"C04 {ROW} install", state == "active", f"dpkg -i of the official package, service is {state}")

    engine = Engine([("wazuh", f"{HOME}/logs/alerts/alerts.json")]).start()
    for _ in range(12):
        sh("sudo -u nobody true", ok=False)
        time.sleep(5)
    files = glob.glob(f"{HOME}/logs/**/*", recursive=True)
    note("files under the manager's logs: " + str(sorted(p for p in files if os.path.isfile(p))))
    note(sh(f"grep -rniE 'jsonout_output|alerts_log|<logall' {HOME}/etc/*.conf; "
            f"grep -rn 'enabled:' {HOME}/engine/*/outputs/ 2>/dev/null; find {HOME} -path '*outputs*' -name '*.yml' "
            "-exec grep -H -E '^(name|enabled):' {} + 2>/dev/null", ok=False))
    alerts = [p for p in files if os.path.basename(p) == "alerts.json"]
    check(f"{ROW} alerts.json", bool(alerts),
          f"after a minute of sign-in activity a default manager has {alerts or 'no alerts.json'} for 1-SEC to follow")
    note(f"reader: {engine.rows()[0]['reader_state']}/{engine.rows()[0]['reason']}")


main(test)
