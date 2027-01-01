"""Quantum-Ready Crypto against real servers and key files that are made here.

nginx, OpenSSL 3.5, OpenSSH 10 and Postfix run in one Alpine container on
127.0.0.1. PostgreSQL and OpenSSH 9.6 come from Ubuntu. testssl.sh, ssh-audit,
openssl and ssh-keygen state the facts, and the official CycloneDX schema checks
the export.

Not covered: 3DES and RC4, because the OpenSSL of both systems has no TLS with
them any more. Unit tests cover these.

Needs: docker, sudo, openssl, nginx not running, python3-jsonschema, ONESEC_BIN,
TESTSSL, SSH_AUDIT, CYCLONEDX (folders of the pinned sources).
"""
import copy
import glob
import json
import os
import socket
import subprocess
import tempfile

import jsonschema

from lib import BIN, Engine, check, kinds, run_row, sh, wait

ROW = "CRYPTO"
ALPINE = "alpine:3.22.1@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
BOX = "onesec-crypto"
WORK = tempfile.mkdtemp(prefix="crypto-")
os.chmod(WORK, 0o755)  # the file rights of a key count only where others can come in
PKI = os.path.join(WORK, "pki")
GOOD, OLD, STALE, CLASSIC, SELF, NOT_TLS, MAIL = 15001, 15002, 15003, 15004, 15005, 15006, 15007
SSH_NEW, SSH_OLD, SSH_CLASSIC, SSH_UBUNTU = 15021, 15022, 15023, 15024
CA = os.path.join(PKI, "ca.crt")


def make_certificates():
    os.makedirs(PKI)
    with open(f"{PKI}/ca.cnf", "w") as f:
        f.write(f"[ca]\ndefault_ca=own\n[own]\ndatabase={PKI}/index.txt\nnew_certs_dir={PKI}\nserial={PKI}/serial\ndefault_md=sha256\n"
                "policy=any\nunique_subject=no\n[any]\ncommonName=supplied\n[here]\nsubjectAltName=IP:127.0.0.1\n[elsewhere]\nsubjectAltName=DNS:other.test\n"
                "[root]\nbasicConstraints=critical,CA:true\n")
    open(f"{PKI}/index.txt", "w").close()
    # The issuer is older than the certificate that ran out.
    sh("openssl", "req", "-new", "-nodes", "-newkey", "rsa:3072", "-keyout", f"{PKI}/ca.key", "-out", f"{PKI}/ca.csr", "-subj", "/CN=onesec-ci-ca")
    sh("openssl", "ca", "-batch", "-config", f"{PKI}/ca.cnf", "-selfsign", "-keyfile", f"{PKI}/ca.key", "-create_serial", "-startdate", "20200101000000Z",
       "-enddate", "20450101000000Z", "-extensions", "root", "-in", f"{PKI}/ca.csr", "-out", CA, "-notext")

    def issue(name, key, *extra, names="here", start="20250101000000Z", end="20400101000000Z"):
        sh("openssl", "req", "-new", "-nodes", "-newkey", *key, "-keyout", f"{PKI}/{name}.key", "-out", f"{PKI}/{name}.csr", "-subj", f"/CN=onesec-ci-{name}")
        sh("openssl", "ca", "-batch", "-config", f"{PKI}/ca.cnf", "-cert", CA, "-keyfile", f"{PKI}/ca.key", "-create_serial", "-startdate", start,
           "-enddate", end, "-extensions", names, *extra, "-in", f"{PKI}/{name}.csr", "-out", f"{PKI}/{name}.crt", "-notext")

    p256 = ("ec", "-pkeyopt", "ec_paramgen_curve:P-256")
    issue("good", p256)
    issue("weak", ("rsa:1024",), "-md", "sha1")
    issue("stale", p256, names="elsewhere", end="20260101000000Z")
    sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", f"{PKI}/self.key", "-out", f"{PKI}/self.crt", "-days", "400",
       "-subj", "/CN=onesec-ci-self", "-addext", "subjectAltName=IP:127.0.0.1")
    for leftover in glob.glob(f"{PKI}/*.pem"):  # copies that openssl ca keeps
        os.remove(leftover)


def box(*command, background=False):
    return sh("docker", "exec", *(["-d"] if background else []), BOX, *command)


def s_server(port, name, *options):
    box("openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", f"/w/pki/{name}.crt", "-key", f"/w/pki/{name}.key", "-www", "-quiet", *options, background=True)


def listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), 2).close()
        return True
    except OSError:
        return False


def start_servers():
    with open(f"{WORK}/nginx.conf", "w") as f:
        f.write(f"""pid /tmp/nginx.pid;
error_log /tmp/nginx.log;
events {{}}
http {{
  access_log off;
  server {{
    listen 127.0.0.1:{GOOD} ssl;
    ssl_certificate /w/pki/good.crt;
    ssl_certificate_key /w/pki/good.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  }}
}}
""")
    sh("docker", "run", "-d", "--name", BOX, "--network", "host", "-v", f"{WORK}:/w", ALPINE, "sleep", "3600")
    box("apk", "add", "-q", "openssl", "nginx", "openssh-server", "openssh-keygen", "postfix")
    print(box("sh", "-c", "openssl version; nginx -v 2>&1; sshd -V 2>&1; postconf mail_version").stdout, flush=True)
    box("nginx", "-c", "/w/nginx.conf", background=True)
    s_server(OLD, "weak", "-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2", "-cipher", "ALL:@SECLEVEL=0")
    s_server(STALE, "stale", "-groups", "X25519MLKEM768:X25519:P-256")  # the OpenSSL of testssl.sh knows only P-256
    s_server(CLASSIC, "good", "-groups", "X25519:P-256")
    s_server(SELF, "self", "-groups", "X25519MLKEM768:X25519:P-256")

    box("ssh-keygen", "-A")
    for port, options in {SSH_NEW: [], SSH_CLASSIC: ["KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256"],
                          SSH_OLD: ["KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", "Ciphers=+3des-cbc", "MACs=+hmac-md5", "HostKeyAlgorithms=+ssh-rsa"]}.items():
        box("/usr/sbin/sshd", "-p", str(port), "-o", "ListenAddress=127.0.0.1", "-o", f"PidFile=/tmp/sshd-{port}.pid", "-o", "PerSourcePenalties=no", *[x for o in options for x in ("-o", o)])
    sh("sudo", "mkdir", "-p", "/run/sshd")
    sh("sudo", "ssh-keygen", "-A")
    sh("sudo", "/usr/sbin/sshd", "-p", str(SSH_UBUNTU), "-o", "ListenAddress=127.0.0.1", "-o", "PidFile=/tmp/sshd-ubuntu.pid")

    box("sh", "-c", f"postconf -e inet_interfaces=127.0.0.1 inet_protocols=ipv4 alias_maps= alias_database= smtpd_tls_security_level=may smtpd_tls_chain_files=/w/pki/mail.pem "
        f"&& cat /w/pki/good.key /w/pki/good.crt > /w/pki/mail.pem && chmod 600 /w/pki/mail.pem && postconf -MX smtp/inet "
        f"&& postconf -M '{MAIL}/inet={MAIL} inet n - n - - smtpd' && postfix start > /tmp/postfix.log 2>&1")
    sh("sudo", "systemctl", "start", "postgresql")
    subprocess.Popen(["python3", "-m", "http.server", "--bind", "127.0.0.1", str(NOT_TLS)], cwd=tempfile.mkdtemp(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for port in (GOOD, OLD, STALE, CLASSIC, SELF, NOT_TLS, MAIL, SSH_NEW, SSH_OLD, SSH_CLASSIC, SSH_UBUNTU, 5432):
        if not wait(lambda: listening(port), 30):
            logs = subprocess.run(["docker", "exec", BOX, "sh", "-c", "cat /tmp/*.log"], capture_output=True, text=True).stdout
            raise RuntimeError(f"nothing listens on port {port}: {logs[-1500:]}")


def onesec(*args, root=False):
    done = sh(*(["sudo"] if root else []), BIN, *args, check_exit=False)
    return done.returncode, done.stdout, done.stderr


def report(*args, root=False):
    code, out, err = onesec("check", *args, "--json", root=root)
    try:
        return code, json.loads(out)["reports"][0]
    except (ValueError, KeyError) as error:
        raise RuntimeError(f"check {args} gave no report: {error}: {out[-500:]} {err[-500:]}")


def by_status(r, status):
    return {c["id"] for c in r["checks"] if c["status"] == status}


def spoken(r):
    return sorted(p["version"] for p in r.get("protocols") or [] if p["type"] == "tls")


def testssl(port, *options):
    out = os.path.join(WORK, f"testssl-{port}-{len(glob.glob(WORK + '/testssl-*'))}.json")
    sh("bash", os.path.join(os.environ["TESTSSL"], "testssl.sh"), "--quiet", "--warnings", "batch", "--color", "0", "--jsonfile", out, *options,
       f"127.0.0.1:{port}", check_exit=False, timeout=400, stdin=subprocess.DEVNULL)
    with open(out) as f:
        return {row["id"]: row["finding"] for row in json.load(f)}


def other_versions(facts):
    names = {"TLS1": "1.0", "TLS1_1": "1.1", "TLS1_2": "1.2", "TLS1_3": "1.3"}
    if not set(names) <= set(facts):
        raise RuntimeError(f"testssl.sh gave no versions: {facts}")
    return sorted(version for name, version in names.items() if facts[name].startswith("offered"))


def servers_with_tls():
    wanted = {
        GOOD: (["1.2", "1.3"], set()),
        OLD: (["1.0", "1.1", "1.2"], {"tls-old-versions", "tls-forward-secrecy", "tls-hybrid-exchange", "cert-key", "cert-signature"}),
        STALE: (None, {"cert-dates", "cert-name"}),
        CLASSIC: (None, {"tls-hybrid-exchange"}),
        SELF: (None, {"cert-chain"}),
    }
    for port, (versions, faults) in wanted.items():
        code, r = report("tls", f"127.0.0.1:{port}", "--ca-file", CA)
        failed = by_status(r, "fail")
        if port in (STALE, CLASSIC, SELF):
            failed.discard("tls-forward-secrecy")  # the default list of OpenSSL allows it
        check(ROW, failed == faults and code == (1 if by_status(r, "fail") else 0), f"TLS port {port}: failed {sorted(failed)}, planted {sorted(faults)}, exit {code}")
        facts = testssl(port, "-p")
        check(ROW, spoken(r) == other_versions(facts) and (versions is None or spoken(r) == versions), f"TLS port {port}: versions {spoken(r)}, testssl.sh {other_versions(facts)}")
        check(ROW, "tls-untested" in by_status(r, "unknown"), f"TLS port {port}: what cannot be tested is named")

    for port, hybrid in ((GOOD, True), (CLASSIC, False)):
        _, r = report("tls", f"127.0.0.1:{port}", "--ca-file", CA)
        facts = testssl(port, "-f")
        groups = " ".join(finding for name, finding in facts.items() if name.startswith("FS"))
        check(ROW, ("tls-hybrid-exchange" in by_status(r, "pass")) == ("MLKEM" in groups) == hybrid, f"TLS port {port}: hybrid exchange {hybrid}; testssl.sh groups {groups[:300]}")

    _, r = report("tls", f"127.0.0.1:{OLD}", "--ca-file", CA)
    leaf = r["certificates"][0]
    text = sh("openssl", "x509", "-in", f"{PKI}/weak.crt", "-noout", "-text").stdout
    check(ROW, leaf["key_bits"] == 1024 and "(1024 bit)" in text and "SHA1" in leaf["signature_algorithm"] and "sha1WithRSA" in text,
          f"certificate facts: {leaf['key_algorithm']} {leaf['key_bits']} {leaf['signature_algorithm']}, as openssl prints")

    code, r = report("tls", f"127.0.0.1:{NOT_TLS}")
    check(ROW, code == 1 and not by_status(r, "pass") and not by_status(r, "fail"), f"a web server without TLS: {[(c['id'], c['status']) for c in r['checks']]}, exit {code}")
    code, r = report("tls", "127.0.0.1:1")
    check(ROW, code == 1 and "tls-connection" in by_status(r, "unknown") and not by_status(r, "pass") and not by_status(r, "fail"), f"a closed port: {[(c['id'], c['status']) for c in r['checks']]}")


def servers_with_starttls():
    _, r = report("tls", f"smtp://127.0.0.1:{MAIL}", "--ca-file", CA)
    facts = testssl(MAIL, "-p", "-t", "smtp")
    check(ROW, spoken(r) == other_versions(facts) != [], f"Postfix with STARTTLS: versions {spoken(r)}, testssl.sh {other_versions(facts)}")
    check(ROW, {"cert-dates", "cert-chain", "cert-name"} <= by_status(r, "pass"), f"Postfix: passed {sorted(by_status(r, 'pass'))}")
    _, r = report("tls", "127.0.0.1", "--starttls", "postgres")
    check(ROW, "1.3" in spoken(r) and r["certificates"], f"PostgreSQL: versions {spoken(r)}, failed {sorted(by_status(r, 'fail'))}")


def ssh_servers():
    wanted = {SSH_NEW: set(), SSH_OLD: {"ssh-old-algorithms"}, SSH_CLASSIC: {"ssh-hybrid-exchange"}, SSH_UBUNTU: set()}
    for port, faults in wanted.items():
        code, r = report("ssh", f"127.0.0.1:{port}")
        check(ROW, by_status(r, "fail") == faults and code == (1 if faults else 0), f"SSH port {port}: failed {sorted(by_status(r, 'fail'))}, planted {sorted(faults)}")
        done = sh("python3", os.path.join(os.environ["SSH_AUDIT"], "ssh-audit.py"), "-j", "--skip-rate-test", "-p", str(port), "127.0.0.1", check_exit=False, timeout=120)
        other = json.loads(done.stdout)
        for use, theirs in (("key exchange", "kex"), ("host key", "key"), ("cipher", "enc"), ("mac", "mac")):
            names = {a["algorithm"] for a in other[theirs] if not a["algorithm"].startswith(("kex-strict-", "ext-info-"))}
            ours = {a["name"] for a in r["algorithms"] if a["use"] == use}
            check(ROW, ours == names != set(), f"SSH port {port}: {len(ours)} names for {use}, ssh-audit {len(names)}, different {sorted(ours ^ names)}")


def this_computer():
    def host():
        _, out, _ = onesec("check", "--host", "--json", root=True)
        return {c["id"]: c for c in json.loads(out)["checks"]}
    settings = sh("sudo", "/usr/sbin/sshd", "-T").stdout
    c = host()
    check(ROW, c["ssh-quantum-safe"]["status"] == "pass" and "sntrup761" in settings, f"settings of this computer: {c['ssh-quantum-safe']['detail']}")
    check(ROW, c["ssh-old-algorithms"]["status"] == "pass", f"settings of this computer: {c['ssh-old-algorithms']['detail']}")
    extra = os.path.join(WORK, "00-onesec.conf")
    with open(extra, "w") as f:
        f.write("KexAlgorithms curve25519-sha256\nCiphers +3des-cbc\n")
    sh("sudo", "install", "-m", "644", extra, "/etc/ssh/sshd_config.d/00-onesec.conf")
    try:
        c = host()
    finally:
        sh("sudo", "rm", "/etc/ssh/sshd_config.d/00-onesec.conf")
    check(ROW, c["ssh-quantum-safe"]["status"] == "fail" and "3des-cbc" in c["ssh-old-algorithms"]["detail"],
          f"with a planted setting: {c['ssh-quantum-safe']['detail']}; {c['ssh-old-algorithms']['detail']}")


def planted_files():
    folder = os.path.join(WORK, "files")
    os.makedirs(folder)
    for name, kind, bits, password in (("ssh_rsa_small", "rsa", "1024", ""), ("ssh_rsa", "rsa", "3072", ""), ("ssh_ed", "ed25519", "256", "ci-only"), ("ssh_ec", "ecdsa", "384", "")):
        sh("ssh-keygen", "-q", "-t", kind, "-b", bits, "-N", password, "-f", f"{folder}/{name}")
    for name in ("good", "weak", "stale"):
        sh("cp", f"{PKI}/{name}.crt", f"{PKI}/{name}.key", folder)
    os.chmod(f"{folder}/good.key", 0o644)
    for name in ("weak", "stale"):
        os.chmod(f"{folder}/{name}.key", 0o600)
    with open(f"{folder}/site.conf", "w") as f:
        f.write("server {\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ciphers HIGH:RC4-SHA;\n ssl_ecdh_curve X25519;\n}\n")
    return folder


def secrets_of(folder):
    """Lines from the second half of each private key, which may appear nowhere."""
    out = []
    for name in os.listdir(folder):
        with open(os.path.join(folder, name)) as f:
            text = f.read()
        if "PRIVATE KEY" in text:
            lines = [line for line in text.splitlines() if line and "-----" not in line]
            out += [line for line in lines[len(lines) // 2:] if len(line) >= 40]
    return out


def key_files(folder):
    _, r = report("crypto", folder)
    objects = {}
    for c in r["checks"]:
        if c["status"] == "fail":
            objects.setdefault(c["id"], set()).add(os.path.basename(c["object"].split(" ")[0]))
    want = {"cert-dates": {"stale.crt"}, "cert-key": {"weak.crt"}, "cert-signature": {"weak.crt"}, "key-size": {"weak.key", "ssh_rsa_small"},
            "key-rights": {"good.key"}, "config-tls-versions": {"site.conf"}, "config-ciphers": {"site.conf"}, "config-hybrid-exchange": {"site.conf"}}
    check(ROW, objects == want, f"planted faults in files: {objects}")
    keys = {os.path.basename(k["where"]): k for k in r["keys"]}
    for name in ("ssh_rsa_small", "ssh_rsa", "ssh_ed", "ssh_ec"):
        bits = sh("ssh-keygen", "-lf", f"{folder}/{name}.pub").stdout.split()[0]
        check(ROW, str(keys[name]["bits"]) == str(keys[name + ".pub"]["bits"]) == bits, f"{name}: {keys[name]['algorithm']} {keys[name]['bits']}, ssh-keygen {bits}")
    check(ROW, keys["ssh_ed"]["locked"] == "yes" and keys["ssh_rsa"]["locked"] == "no", "keys with and without a password are told apart")
    return json.dumps(r)


def validator():
    folder = os.path.join(os.environ["CYCLONEDX"], "schema")
    base = "http://cyclonedx.org/schema/"
    store = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        with open(os.path.join(folder, name)) as f:
            store[base + name] = json.load(f)
    schema = store[base + "bom-1.6.schema.json"]
    return jsonschema.Draft7Validator(schema, resolver=jsonschema.RefResolver(base + "bom-1.6.schema.json", schema, store=store))


def inventory(folder):
    out = os.path.join(WORK, "cbom.json")
    args = ["--tls", f"127.0.0.1:{GOOD}", "--tls", f"127.0.0.1:{OLD}", "--ssh", f"127.0.0.1:{SSH_NEW}", "--path", folder, "--ca-file", CA]
    code, _, err = onesec("export", "cbom", *args, "--output", out)
    with open(out) as f:
        text = f.read()
    bom = json.loads(text)
    v = validator()
    errors = [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:150]}" for e in v.iter_errors(bom)]
    check(ROW, code == 0 and not errors and len(bom["components"]) > 20, f"CBOM with {len(bom['components'])} entries against the CycloneDX 1.6 schema: {errors[:5]} {err[-200:]}")
    broken = copy.deepcopy(bom)
    broken["components"][0]["cryptoProperties"]["assetType"] = "planted"
    check(ROW, any(v.iter_errors(broken)), "the schema refuses a planted mistake")
    refs = [c["bom-ref"] for c in bom["components"]]
    check(ROW, len(refs) == len(set(refs)), f"{len(refs)} references, all different")
    certificates = sum(c["cryptoProperties"]["assetType"] == "certificate" for c in bom["components"])
    with Engine({"quantum_crypto": {"cbom": {"file": out}}}, folder=tempfile.mkdtemp(dir=WORK)) as engine:
        status = engine.evidence("quantum_crypto")["cbom"]
        check(ROW, status["AssetsByType"]["certificate"] == certificates and status["Unsupported"] == 0 and status["Conflicting"] == 0 and status["CertificatesExpired"] == 1,
              f"the engine reads the export: {status['AssetsByType']}, conflicting {status['Conflicting']}, expired {status['CertificatesExpired']}")
    code, plan, _ = onesec("export", "crypto-plan", *args, "--format", "json")
    steps = [s["step"] for s in json.loads(plan)["steps"]]
    check(ROW, code == 0 and steps == sorted(steps) and steps[:3] == [1, 2, 3] and "IR 8547" in plan, f"plan with steps {steps}")
    return text + plan


def schedule(folder):
    port = 15030
    s_server(port, "good", "-groups", "X25519MLKEM768:X25519", "-tls1_3")
    wait(lambda: listening(port), 20)
    home = tempfile.mkdtemp(dir=WORK)
    settings = {"scan": {"tls": [f"127.0.0.1:{port}", "127.0.0.1:1"], "ssh": [f"127.0.0.1:{SSH_CLASSIC}"], "files": [folder], "ca_file": CA}}
    seen = ""

    def run():
        nonlocal seen
        with Engine({"quantum_crypto": settings}, folder=home) as engine:
            status = wait(lambda: (lambda s: s if s["Servers"] and not s["LastRun"].startswith("0001") else None)(engine.evidence("quantum_crypto")["scan"]), 60)
            alerts = engine.alerts("quantum_crypto")
            seen += json.dumps(alerts) + engine.tail(200000)
            return status, alerts
    status, first = run()
    check(ROW, status and status["Unreachable"] == ["tls 127.0.0.1:1"], f"first run: {status}")
    check(ROW, {"cert_dates", "cert_key", "key_size", "key_rights", "ssh_hybrid_exchange"} <= set(kinds(first)) and "hybrid_exchange_lost" not in kinds(first), f"first run: {kinds(first)}")
    _, second = run()
    check(ROW, sorted(a["id"] for a in second) == sorted(a["id"] for a in first), f"after a restart: {len(second)} alerts, {len(first)} before")
    box("pkill", "-f", f"accept 127.0.0.1:{port}")
    wait(lambda: not listening(port), 20)
    s_server(port, "good", "-groups", "X25519", "-tls1_3")
    wait(lambda: listening(port), 20)
    _, third = run()
    new = [a for a in third if a["id"] not in {b["id"] for b in first}]
    check(ROW, kinds(new) == ["hybrid_exchange_lost"] and len(new) == 1 and new[0]["severity"] == "MEDIUM", f"the server lost its hybrid exchange: {[(a['type'], a['severity']) for a in new]}")
    with open(os.path.join(home, "nats", "crypto-scan.json")) as f:
        return seen + f.read()


def refused_settings():
    for name, scan in {"no list": {"interval_hours": 5}, "a wrong name": {"tls": ["127.0.0.1"], "interval": 5}, "a wrong number": {"tls": ["127.0.0.1"], "interval_hours": 0}}.items():
        engine = Engine({"quantum_crypto": {"scan": scan}}, folder=tempfile.mkdtemp(dir=WORK))
        engine.write_config()
        done = sh(BIN, "check", "--config", engine.path, "--json", check_exit=False, env=engine.env(), cwd=engine.folder)
        check(ROW, done.returncode == 1 and "scan" in done.stdout, f"settings with {name} are refused before a start")


def main():
    make_certificates()
    try:
        start_servers()
        servers_with_tls()
        servers_with_starttls()
        ssh_servers()
        this_computer()
        folder = planted_files()
        secrets = secrets_of(folder)
        output = key_files(folder) + inventory(folder) + schedule(folder)
        check(ROW, len(secrets) >= 10 and not any(s in output for s in secrets), f"{len(secrets)} lines of private keys appear in no report, export, alert, log or state file")
        refused_settings()
    finally:
        subprocess.run(["docker", "rm", "-f", BOX], capture_output=True)


run_row(ROW, main)
