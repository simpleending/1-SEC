"""Decoy accounts at a real Samba domain controller, seen by Zeek and Suricata.

1-SEC has no reader for the log of Samba. The guide says that Kerberos is seen by
Zeek or Suricata, so both watch the cable to the controller while the Kerberos
programs of MIT ask for tickets. One engine reads Zeek, another one Suricata.

At the end one person asks for tickets of many ordinary services: first with the
usual encryption, which is what a busy morning looks like, then with the old RC4,
which is what somebody does who wants to guess the passwords of services. Samba
gives no ticket without a password, so AS-REP roasting cannot be tried here.

Needs root on a CI runner, docker, krb5-user, suricata, ONESEC_BIN, SAMBA_IMAGE, ZEEK_IMAGE.
"""
import glob
import os
import subprocess
import sys
import time

from lib import Engine, check, run_row, sh, wait
from samba_dc import ADDRESS, BASE, CABLE, GATEWAY, REALM, Domain

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test runs a domain controller. It runs only on a CI runner.")

ROW = "DECOYS-KERBEROS"
SERVICE, ORDINARY = "MSSQLSvc/old9.corp.example", "HTTP/wiki.corp.example"
NAMES = ["svc-payroll-old", "svc-archive-old", "svc-backup-old", SERVICE]
TRIED, USED = "decoy_account_tried", "decoy_account_used"
OPEN_ACCOUNT = 512 | 0x400000  # no pre-authentication


class Client:
    """The Kerberos programs on another computer than the controller."""

    def __init__(self, folder):
        self.env = dict(os.environ, KRB5_CONFIG=os.path.join(folder, "krb5.conf"), KRB5CCNAME="FILE:" + os.path.join(folder, "tickets"))
        with open(self.env["KRB5_CONFIG"], "w") as f:
            f.write(f"[libdefaults]\n default_realm = {REALM}\n dns_lookup_kdc = false\n rdns = false\n dns_canonicalize_hostname = false\n"
                    f"[realms]\n {REALM} = {{\n  kdc = {ADDRESS}\n }}\n")

    def sign_in(self, name, secret):
        done = subprocess.run(["kinit", name], input=secret + "\n", capture_output=True, text=True, env=self.env, timeout=60)
        return done.returncode == 0, (done.stdout + done.stderr).strip()

    def ticket(self, service, *more):
        done = subprocess.run(["kvno", *more, service], capture_output=True, text=True, env=self.env, timeout=60)
        if done.returncode:
            raise RuntimeError("no ticket for " + service + ": " + done.stderr)

    def forget(self):
        subprocess.run(["kdestroy", "-A"], env=self.env, capture_output=True)


def watchers(folder):
    zeek, suricata = os.path.join(folder, "zeek"), os.path.join(folder, "suricata")
    os.makedirs(zeek)
    os.makedirs(suricata)
    with open(os.path.join(folder, "lab.zeek"), "w") as f:
        f.write("redef LogAscii::use_json = T;\n")
    sh("docker", "run", "-d", "--name", "lab-zeek", "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "-v", f"{zeek}:/logs",
       "-v", f"{folder}/lab.zeek:/lab.zeek:ro", "-w", "/logs", os.environ["ZEEK_IMAGE"], "zeek", "-C", "-i", CABLE, "/lab.zeek")
    # Or the computer hands over packets larger than the cable takes, and Suricata drops them.
    off = [x for name in ("tx", "tso", "gso", "gro") for x in (name, "off")]
    sh("ethtool", "-K", CABLE, *off, check_exit=False)
    inside = sh("docker", "inspect", "-f", "{{.State.Pid}}", "lab-dc").stdout.strip()
    sh("nsenter", "-t", inside, "-n", "ethtool", "-K", "eth0", *off)
    rules = os.path.join(folder, "none.rules")
    open(rules, "w").close()
    subprocess.Popen(["suricata", "-c", "/etc/suricata/suricata.yaml", "-i", CABLE, "-l", suricata, "-k", "none", "-S", rules],
                     stdout=open(os.path.join(folder, "suricata.out"), "w"), stderr=subprocess.STDOUT)

    def text(path):
        try:
            with open(path, errors="replace") as f:
                return f.read()
        except OSError:
            return ""
    if not wait(lambda: "Engine started" in text(os.path.join(suricata, "suricata.log")), 90, 1):
        raise RuntimeError("Suricata did not start: " + text(os.path.join(folder, "suricata.out"))[-1500:])
    def zeek_sees():
        sh("ldapsearch", "-x", "-H", "ldap://" + ADDRESS, "-s", "base", "-b", "", "defaultNamingContext", check_exit=False)
        return os.path.exists(os.path.join(zeek, "conn.log"))
    if not wait(zeek_sees, 90, 3):
        raise RuntimeError("Zeek writes nothing: " + sh("docker", "logs", "lab-zeek", check_exit=False).stderr[-1500:])
    return {"zeek": zeek, "suricata": os.path.join(suricata, "eve.json")}


def decoys(engine, kind=None):
    return [a for a in engine.alerts("auth_fortress") if a["type"] in (TRIED, USED) and (kind is None or a["type"] == kind)]


def main():
    dc = Domain()
    dc.start()
    keys = {name: dc.user(name) for name in ("anna", "wiki", "svc-payroll-old", "svc-archive-old", "svc-backup-old")}
    for service, account in ((SERVICE, "svc-payroll-old"), (ORDINARY, "wiki")):
        dc.run("samba-tool", "spn", "add", service, account)
    dc.flags("svc-archive-old", OPEN_ACCOUNT)
    for kind, only in (("app", 24), ("old", 4)):  # 24 is AES alone, 4 is RC4 alone. Without a number, Samba gives RC4.
        for i in range(6):
            name = f"{kind}{i}"
            dc.user(name)
            dc.run("samba-tool", "spn", "add", f"HTTP/{name}.corp.example", name)
            dc.modify(f"dn: CN={name},CN=Users,{BASE}\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: {only}\n")
    client = Client(dc.folder)
    logs = watchers(dc.folder)
    engines = {}
    try:
        for kind, path in logs.items():
            engines[kind] = Engine({"auth_fortress": {"decoy_accounts": NAMES}, "network_guardian": {}}, name=kind,
                                   extra={"collectors": {"enabled": True, "sources": [{"type": kind, "log_path": path}]}})
            engines[kind].start()
        time.sleep(3)

        # An ordinary morning: a typing error, a sign-in, a ticket for the wiki.
        first, _ = client.sign_in("anna", "wrong")
        second, said = client.sign_in("anna", keys["anna"])
        client.ticket(ORDINARY)
        check(f"{ROW} ordinary setup", not first and second, f"the wrong password was refused and the right one accepted: {said}")
        time.sleep(15)
        for kind, engine in engines.items():
            check(f"{ROW} {kind} ordinary account", not decoys(engine), f"{len(decoys(engine))} alerts about decoys")

        def expect(what, name, kind, level):
            for sensor, engine in engines.items():
                hit = wait(lambda: [a for a in decoys(engine, kind) if name in a["description"]], 60, 2)
                check(f"{ROW} {sensor} {what}", len(hit) == 1 and hit[0]["severity"] == level and GATEWAY in hit[0]["description"],
                      f"{len(hit)} alert(s): {[(a['severity'], a['description'][:230]) for a in hit]}")

        client.ticket(SERVICE)
        expect("ticket for the service of a decoy", SERVICE, TRIED, "HIGH")
        client.forget()
        good, said = client.sign_in("svc-payroll-old", "wrong")
        check(f"{ROW} wrong password setup", not good, said)
        expect("wrong password", '"svc-payroll-old"', TRIED, "HIGH")
        good, said = client.sign_in("svc-payroll-old", keys["svc-payroll-old"])
        check(f"{ROW} right password setup", good, said or "a ticket")
        expect("right password", '"svc-payroll-old"', USED, "CRITICAL")
        # Samba asks for the password here too, other than Windows. So a ticket without one cannot be tried.
        client.forget()
        good, said = client.sign_in("svc-archive-old", "wrong")
        check(f"{ROW} account without pre-authentication setup", not good and "incorrect" in said.lower(), said)
        time.sleep(15)
        for sensor, engine in engines.items():
            hit = [a for a in decoys(engine) if '"svc-archive-old"' in a["description"]]
            check(f"{ROW} {sensor} account without pre-authentication", len(hit) == 1 and hit[0]["type"] == TRIED and hit[0]["severity"] == "HIGH", f"{[(a['severity'], a['type'], a['description'][:230]) for a in hit]}")
            extra = [a["description"][:120] for a in decoys(engine) if "anna" in a["description"] and SERVICE not in a["description"] or "svc-backup-old" in a["description"]]
            check(f"{ROW} {sensor} nobody else", not extra, str(extra))

        def roasting(engine):
            return engine.alerts("network_guardian", "kerberoasting")
        client.forget()
        client.sign_in("anna", keys["anna"])
        for i in range(6):
            client.ticket(f"HTTP/app{i}.corp.example")
        shown = subprocess.run(["klist", "-e"], capture_output=True, text=True, env=client.env).stdout
        if sum("aes" in part and "arcfour" not in part for part in shown.split("HTTP/app")[1:]) < 6:
            raise RuntimeError("these are no AES tickets: " + shown[-1500:])
        time.sleep(15)
        for sensor, engine in engines.items():
            check(f"{ROW} {sensor} six ordinary tickets", shown.count("HTTP/app") == 6 and not roasting(engine), f"{shown.count('HTTP/app')} tickets, {len(roasting(engine))} alerts")
        for i in range(6):
            client.ticket(f"HTTP/old{i}.corp.example", "-e", "rc4-hmac")
        shown = subprocess.run(["klist", "-e"], capture_output=True, text=True, env=client.env).stdout
        weak = sum("arcfour" in part for part in shown.split("HTTP/old")[1:])
        if weak < 6:
            raise RuntimeError("these are no RC4 tickets: " + shown[-1500:])
        for sensor, engine in engines.items():
            found = wait(lambda: roasting(engine), 60, 2)
            check(f"{ROW} {sensor} six RC4 tickets", len(found) == 1 and found[0]["severity"] == "CRITICAL" and GATEWAY in found[0]["description"], f"{[(a['severity'], a['description'][:200]) for a in found]}")
    finally:
        for sensor, path in logs.items():
            for file in glob.glob(os.path.join(path, "kerberos.log")) if os.path.isdir(path) else [path]:
                with open(file, errors="replace") as f:
                    lines = [line for line in f if '"event_type":"krb5"' in line or "request_type" in line]
                print(f"--- {sensor}: {len(lines)} lines\n" + "".join(lines)[:6000], flush=True)
        for engine in engines.values():
            engine.stop()


run_row(ROW, main)
