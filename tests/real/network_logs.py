"""Firewall logs, Suricata, Zeek and NetFlow, from real programs on real packets.

A network namespace ("office") plays the other computer. Its only way out is a
virtual cable to this runner, so nothing here leaves the runner, and the port
scan runs inside that namespace against this runner only.

1. Suricata, Zeek and softflowd watch the cable. An ordinary minute of web pages
   and name lookups must stay quiet. Then come a port scan, lookups of names
   that do not exist, and one request that a test rule of each sensor matches.
   Two certificates: one of an own server that begins only tomorrow, and one of a
   server in the internet that no known authority signed.
2. iptables and then UFW stop and log a scan. The lines arrive by rsyslog, from
   a file and from the systemd journal.
3. Made-up syslog lines name an innocent address. It must not be blocked.
4. Wrong passwords from an IPv6 network lead to a real block that is longer the
   second time and is on the list for other firewalls.

Needs root on a CI runner, docker, and ONESEC_BIN and ZEEK_IMAGE.
"""
import datetime
import http.server
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from lib import Engine, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test changes the firewall and scans ports. It runs only on a CI runner.")

ROW = "NETWORK-LOGS"
WORK = tempfile.mkdtemp(prefix="network-")
os.chmod(WORK, 0o755)
HERE, OFFICE = "10.66.0.1", "10.66.0.2"               # inside
PUBLIC, SCANNER = "203.0.113.1", "203.0.113.77"       # from the internet
SCANNER2, INNOCENT = "203.0.113.78", "198.51.100.99"
SERIOUS = ("MEDIUM", "HIGH", "CRITICAL")
RUNNING = []


def office(*args, **kw):
    return sh("ip", "netns", "exec", "office", *args, **kw)


def background(*args, log=None):
    """Start a program that runs until the end of the test."""
    path = os.path.join(WORK, log or os.path.basename(args[0]) + ".log")
    with open(path, "ab") as out:
        RUNNING.append(subprocess.Popen(args, stdout=out, stderr=out, stdin=subprocess.DEVNULL))
    return RUNNING[-1], path


def text(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def engine(name, sources=(), **extra):
    """An engine that only reads what this test gives it."""
    if sources:
        extra["collectors"] = {"enabled": True, "sources": list(sources)}
    return Engine({"network_guardian": {}, "quantum_crypto": {}, "runtime_watcher": {"process_monitor": False, "realtime_enabled": False}},
                  extra=extra, folder=tempfile.mkdtemp(prefix=name + "-", dir=WORK), name=name)


def lines(e):
    return e.get("/api/v1/status")["file_source_coverage"]["rows"][0].get("lines") or 0


def serious(e):
    return [a for a in e.alerts() if a["severity"] in SERIOUS]


def brief(alerts):
    return "; ".join(sorted({f"{a['severity']} {a['title']}" for a in alerts})) or "no alert"


def scans(e, kind, source):
    return [a for a in e.alerts("network_guardian", kind) if source in a["description"]]


def expect_one(name, found, what, level, seconds=150):
    """The finding appears, at the right level, and a moment later still only once."""
    wait(found, seconds, 2)
    time.sleep(3)
    got = found()
    check(f"{ROW} {name}", len(got) == 1 and got[0]["severity"] == level, f"{what}: {len(got)} alert(s), {brief(got)}")


def network():
    sh("ip", "netns", "add", "office")
    sh("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "lab1")
    sh("ip", "link", "set", "lab1", "netns", "office")
    for address in (HERE, PUBLIC):
        sh("ip", "addr", "add", address + "/24", "dev", "lab0")
    sh("ip", "link", "set", "lab0", "up")
    office("ip", "link", "set", "lo", "up")
    for address in (OFFICE, SCANNER, SCANNER2):
        office("ip", "addr", "add", address + "/24", "dev", "lab1")
    office("ip", "link", "set", "lab1", "up")
    for end, run in (("lab0", sh), ("lab1", office)):  # packets on the cable look like those on a real one
        run("ethtool", "-K", end, "tx", "off", "rx", "off", "tso", "off", "gso", "off", "gro", "off", check_exit=False)


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"an ordinary page\n" * 200
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def servers():
    """A web server with and without TLS, and a name server."""
    def made(*args):
        sh("openssl", *args, cwd=WORK)

    made("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365", "-subj", "/CN=Lab CA", "-keyout", "ca.key", "-out", "ca.pem")
    made("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=shop.example", "-keyout", "shop.key", "-out", "shop.csr")
    with open(os.path.join(WORK, "san"), "w") as f:
        f.write("subjectAltName=DNS:shop.example\n")
    made("x509", "-req", "-in", "shop.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "300", "-extfile", "san", "-out", "shop.pem")
    # An authority that Zeek is told to know, and a certificate of the Lab CA that begins tomorrow.
    made("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365", "-subj", "/CN=Known Lab CA", "-keyout", "known.key", "-out", "known.pem")
    made("x509", "-in", "known.pem", "-outform", "DER", "-out", "known.der")
    for name, ca in (("bank", "known"), ("odd", "ca"), ("early", "ca")):
        made("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}.example", "-keyout", name + ".key", "-out", name + ".csr")
        if name != "early":
            made("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-CAcreateserial", "-days", "300", "-out", name + ".pem")
    with open(os.path.join(WORK, "ca.cnf"), "w") as f:
        f.write("[ca]\ndefault_ca=lab\n[lab]\ndatabase=index\nnew_certs_dir=.\nserial=number\ndefault_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n")
    open(os.path.join(WORK, "index"), "w").close()
    with open(os.path.join(WORK, "number"), "w") as f:
        f.write("1000\n")
    day = datetime.datetime.now(datetime.timezone.utc)
    made("ca", "-batch", "-config", "ca.cnf", "-in", "early.csr", "-cert", "ca.pem", "-keyfile", "ca.key", "-out", "early.pem",
         "-startdate", (day + datetime.timedelta(hours=30)).strftime("%Y%m%d%H%M%SZ"), "-enddate", (day + datetime.timedelta(days=300)).strftime("%Y%m%d%H%M%SZ"))

    def context(name, *older):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(os.path.join(WORK, name + ".pem"), os.path.join(WORK, name + ".key"))
        if older:  # TLS 1.3 would hide the certificate from the sensors
            tls.maximum_version = ssl.TLSVersion.TLSv1_2
        return tls

    for port, wrap in ((8080, None), (8443, context("shop")), (8444, context("shop", 1)), (8445, context("bank", 1)), (8446, context("odd", 1)), (8447, context("early", 1))):
        server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Page)
        if wrap:
            server.socket = wrap.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    background("dnsmasq", "--keep-in-foreground", "--bind-interfaces", "--listen-address=" + HERE, "--no-resolv", "--no-hosts",
               "--address=/shop.example/" + HERE, "--local=/com/")
    if not wait(lambda: HERE in office("dig", "@" + HERE, "+short", "+time=1", "+tries=1", "shop.example", check_exit=False).stdout, 20):
        raise RuntimeError("the name server does not answer: " + text(os.path.join(WORK, "dnsmasq.log")))


def certificate(name, address, port):
    """The office goes on with this server, whatever its certificate says."""
    office("curl", "-sS", "-k", "-m", "5", "-o", "/dev/null", "--interface", OFFICE, "--resolve", f"{name}.example:{port}:{address}", f"https://{name}.example:{port}/")


def browse(path="/"):
    office("dig", "@" + HERE, "+short", "+time=2", "+tries=1", "shop.example")
    office("curl", "-sS", "-m", "5", "-o", "/dev/null", "--resolve", f"shop.example:8080:{HERE}", f"http://shop.example:8080{path}")
    office("curl", "-sS", "-m", "5", "-o", "/dev/null", "--cacert", os.path.join(WORK, "ca.pem"),
           "--resolve", f"shop.example:8443:{HERE}", "https://shop.example:8443/")


def scan(target, source, ports):
    office("nmap", "-n", "-Pn", "-sS", "-T4", "--max-retries", "1", "-e", "lab1", "-S", source, "-p", ports, target, timeout=120)


def suricata():
    folder = os.path.join(WORK, "suricata")
    os.makedirs(folder)
    rules = os.path.join(WORK, "test.rules")
    with open(rules, "w") as f:
        f.write('alert http any any -> any any (msg:"Lab marker"; flow:established,to_server; http.uri; content:"/lab-marker"; priority:1; sid:1000001; rev:1;)\n')
    _, log = background("suricata", "-c", "/etc/suricata/suricata.yaml", "-i", "lab0", "-l", folder, "-k", "none", "-S", rules)
    if not wait(lambda: "Engine started" in text(os.path.join(folder, "suricata.log")), 90):
        raise RuntimeError("Suricata did not start: " + text(log)[-1500:])
    return os.path.join(folder, "eve.json")


def zeek():
    folder = os.path.join(WORK, "zeek")
    os.makedirs(folder)
    with open(os.path.join(WORK, "known.der"), "rb") as f:
        known = "".join(f"\\x{byte:02x}" for byte in f.read())
    with open(os.path.join(WORK, "lab.zeek"), "w") as f:
        f.write(f"""@load protocols/ssl/validate-certs
redef SSL::root_certs += {{ ["CN=Known Lab CA"] = "{known}" }};
""" + """redef LogAscii::use_json = T;
redef enum Notice::Type += { Lab_Marker };
event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    {
    if ( /lab-marker/ in original_URI )
        NOTICE([$note=Lab_Marker, $msg="Lab marker", $conn=c]);
    }
""")
    sh("docker", "run", "-d", "--name", "lab-zeek", "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
       "-v", f"{folder}:/logs", "-v", f"{WORK}/lab.zeek:/lab.zeek:ro", "-w", "/logs", os.environ["ZEEK_IMAGE"],
       "zeek", "-C", "-i", "lab0", "/lab.zeek", timeout=300)

    def started():
        browse()
        return os.path.exists(os.path.join(folder, "conn.log")) or os.path.exists(os.path.join(folder, "dns.log"))

    if not wait(started, 90, 2):
        done = sh("docker", "logs", "lab-zeek", check_exit=False)
        raise RuntimeError("Zeek writes nothing: " + (done.stdout + done.stderr)[-1500:])
    return folder


def sensors():
    sources = {"Suricata": {"type": "suricata", "log_path": suricata()}, "Zeek": {"type": "zeek", "log_path": zeek()}}
    os.makedirs("/run/softflowd", exist_ok=True)
    for version in ("5", "9", "10"):
        port = udp_port()
        sources["NetFlow " + version] = {"type": "netflow", "listen": f"127.0.0.1:{port}", "senders": ["127.0.0.1"]}
        name = os.path.join(WORK, "softflowd" + version)
        process, log = background("softflowd", "-d", "-i", "lab0", "-v", version, "-n", f"127.0.0.1:{port}", "-p", name + ".pid", "-c", name + ".ctl",
                                  *(word for limit in ("maxlife=60", "general=10", "tcp=10", "tcp.rst=5", "tcp.fin=5", "udp=10", "expint=5") for word in ("-t", limit)),
                                  log=f"softflowd{version}.log")
        time.sleep(1)
        if process.poll() is not None:
            raise RuntimeError("softflowd ended: " + text(log)[-800:])

    engines = {name: engine("sensor" + str(i), [source]) for i, (name, source) in enumerate(sources.items())}
    try:
        for e in engines.values():
            e.start()
        end = time.monotonic() + 60
        while time.monotonic() < end:
            browse()
            certificate("shop", HERE, 8444)    # an own authority inside
            certificate("bank", PUBLIC, 8445)  # a known authority in the internet
            time.sleep(1)
        for name, e in engines.items():
            read = wait(lambda e=e: lines(e), 60, 2)
            found = serious(e)
            check(f"{ROW} {name} quiet", read and not found, f"records were read: {bool(read)}; ordinary traffic gives {brief(found)}")

        for name in ("Suricata", "Zeek"):
            about = engines[name].alerts("quantum_crypto", "cert_unknown_authority") + engines[name].alerts("quantum_crypto", "cert_not_yet_valid")
            check(f"{ROW} {name} good certificates", not about, f"an own authority inside and a known one in the internet: {brief(about)}")
        for _ in range(3):
            certificate("early", HERE, 8447)
            certificate("odd", PUBLIC, 8446)
        for name in ("Suricata", "Zeek"):
            expect_one(f"{name} begins tomorrow", lambda e=engines[name]: e.alerts("quantum_crypto", "cert_not_yet_valid"), "an own server with a certificate from tomorrow", "MEDIUM", 60)
        expect_one("Zeek unknown authority", lambda: engines["Zeek"].alerts("quantum_crypto", "cert_unknown_authority"), "a server in the internet that nobody vouches for", "LOW", 60)
        silent = [a for a in engines["Suricata"].alerts("quantum_crypto", "cert_unknown_authority")]
        check(f"{ROW} Suricata unknown authority", not silent, f"Suricata does not check the chain, so nothing is claimed: {brief(silent)}")

        browse("/lab-marker")
        for i in range(140):
            office("dig", "@" + HERE, "+short", "+time=1", "+tries=1", f"table-river-{i}.com", check_exit=False)
        scan(HERE, OFFICE, "1-1000")
        for name, e in engines.items():
            expect_one(f"{name} scan", lambda e=e: scans(e, "vertical_scan", OFFICE), "a port scan from inside", "HIGH")
            if name.startswith("NetFlow"):
                continue
            expect_one(f"{name} names", lambda e=e: e.alerts("network_guardian", "dga_domain"), "140 lookups of domains that do not exist", "MEDIUM")
            markers = e.alerts("runtime_watcher", "external_finding_match")
            check(f"{ROW} {name} finding", len(markers) == 1 and name.lower() in markers[0]["description"].lower() and "not checked by 1-SEC" in markers[0]["description"],
                  f"the rule of {name} is shown once and as its report: {len(markers)} alert(s), {brief(markers)}")
        for name, e in engines.items():
            row = e.get("/api/v1/status")["file_source_coverage"]["rows"][0]
            check(f"{ROW} {name} readable", not row.get("unconfirmed_lines"), f"records that were not understood: {row.get('unconfirmed_lines') or 0}")
    finally:
        for e in engines.values():
            e.stop()
        sh("docker", "rm", "-f", "lab-zeek", check_exit=False)
        for process in RUNNING:
            if os.path.basename(process.args[0]) in ("suricata", "softflowd"):
                process.send_signal(signal.SIGINT)


LOG_RULE = ("INPUT", "-i", "lab0", "-p", "tcp", "--syn", "-m", "multiport", "!", "--dports", "8080,8443")


def firewall():
    kernel_log, port = "/var/log/onesec-kern.log", udp_port()
    with open("/etc/rsyslog.d/05-onesec-test.conf", "w") as f:
        f.write(f':msg, contains, "SRC=" {kernel_log}\n:msg, contains, "SRC=" @127.0.0.1:{port}\n')
    sh("rsyslogd", "-N1")
    sh("systemctl", "restart", "rsyslog")
    sh("iptables", "-I", *LOG_RULE, "-j", "DROP")
    sh("iptables", "-I", *LOG_RULE, "-m", "limit", "--limit", "20/second", "--limit-burst", "100", "-j", "LOG", "--log-prefix", "DROP: ")
    office("nmap", "-n", "-Pn", "-sS", "--max-retries", "0", "-e", "lab1", "-S", OFFICE, "-p", "9", HERE)
    if not wait(lambda: "DROP: " in text(kernel_log), 20):
        raise RuntimeError("the kernel lines do not reach rsyslog: " + sh("dmesg").stdout[-800:])

    engines = {
        "file": engine("fwfile", [{"type": "firewall", "log_path": kernel_log}]),
        "journal": engine("fwjournal", [{"type": "firewall"}]),
        # This one may really block, so that a made-up line has its chance.
        "syslog": engine("fwsyslog", syslog={"enabled": True, "protocol": "udp", "host": "127.0.0.1", "port": port},
                         enforcement={"enabled": True, "dry_run": False, "preset": "strict"}),
    }
    try:
        for e in engines.values():
            e.start()
        for _ in range(15):
            browse()
            time.sleep(1)
        for knock in ("22", "23", "445"):
            scan(PUBLIC, SCANNER2, knock)
        time.sleep(5)
        for name, e in engines.items():
            found = serious(e)
            check(f"{ROW} firewall {name} quiet", not found, f"web pages and three single knocks give {brief(found)}")

        scan(PUBLIC, SCANNER, "1-200")
        scan(HERE, OFFICE, "1-200")
        for name, e in engines.items():
            expect_one(f"iptables {name} internet", lambda e=e: scans(e, "stopped_scan", SCANNER), "a stopped scan from the internet", "MEDIUM", 60)
            expect_one(f"iptables {name} inside", lambda e=e: scans(e, "vertical_scan", OFFICE), "a stopped scan from inside", "HIGH", 60)

        for rule in (("-j", "DROP"), ("-m", "limit", "--limit", "20/second", "--limit-burst", "100", "-j", "LOG", "--log-prefix", "DROP: ")):
            sh("iptables", "-D", *LOG_RULE, *rule)
        for words in (("allow", "in", "on", "eth0"), ("allow", "in", "on", "lab0", "to", "any", "port", "8080", "proto", "tcp"), ("logging", "high"), ("--force", "enable")):
            sh("ufw", *words)
        print(sh("ufw", "status", "verbose").stdout[:600], flush=True)
        scan(PUBLIC, SCANNER2, "1-200")
        for name, e in engines.items():
            expect_one(f"UFW {name} internet", lambda e=e: scans(e, "stopped_scan", SCANNER2), "a scan that UFW stopped", "MEDIUM", 60)
        if "[UFW BLOCK]" not in text(kernel_log):
            check(f"{ROW} UFW lines", False, "UFW wrote no line")

        made_up(engines["syslog"], port)
    finally:
        sh("ufw", "--force", "disable", check_exit=False)
        for e in engines.values():
            e.stop()
        os.remove("/etc/rsyslog.d/05-onesec-test.conf")
        sh("systemctl", "restart", "rsyslog", check_exit=False)


def made_up(e, port):
    """Anyone who reaches the syslog port can write any line."""
    def packets():
        return sum((m.get("evidence") or {}).get("firewall_logs", {}).get("packets_stopped", 0) for m in e.get("/api/v1/modules")["modules"] if m["name"] == "network_guardian")

    before = packets()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(1, 301):
            for line in (f"<4>Jan  1 00:00:00 web1 kernel: [UFW BLOCK] IN=eth0 OUT= SRC={INNOCENT} DST=192.0.2.{i % 250 + 1} LEN=60 PROTO=TCP SPT=40000 DPT={i} SYN URGP=0",
                         f"<4>Jan  1 00:00:00 web1 kernel: ACCEPT: IN=eth0 OUT= SRC={INNOCENT} DST=192.0.2.1 LEN=60 PROTO=TCP SPT=40000 DPT={i} SYN URGP=0",
                         f"<134>Jan  1 00:00:00 filterlog[1]: 4,,,1000000103,em0,match,block,in,4,0x0,,52,1,0,DF,6,tcp,60,{INNOCENT},192.0.2.1,40000,{i},0,S,1,,64240,,mss"):
                s.sendto(line.encode(), ("127.0.0.1", port))
            time.sleep(0.01)
    arrived = wait(lambda: packets() - before >= 300, 30)
    time.sleep(5)
    rules = sh("iptables-save").stdout + sh("ip6tables-save").stdout
    records = e.get("/api/v1/enforce/history?limit=100000").get("records") or []
    blocked = [r for r in records if r.get("action") == "block_ip" and r.get("status") == "SUCCESS"]
    check(f"{ROW} made-up lines", arrived and INNOCENT not in rules and not blocked,
          f"lines arrived: {bool(arrived)}; the address is in the firewall: {INNOCENT in rules}; blocks by this engine: {len(blocked)}")


def longer_blocks():
    """A real block of an IPv6 network, and the list for other firewalls."""
    log, network6 = os.path.join(WORK, "auth.log"), "2001:db8:5:6::/64"
    open(log, "w").close()

    def guess(address):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with open(log, "a") as f:
            for i in range(20):
                f.write(f"{now} web1 sshd[{4000 + i}]: Failed password for root from {address} port {50000 + i} ssh2\n")

    def blocked():
        return sh("ip6tables", "-w", "-C", "INPUT", "-s", network6, "-j", "DROP", check_exit=False).returncode == 0

    action = {"action": "block_ip", "min_severity": "HIGH", "params": {"duration": "20s"}}
    enforcement = {"enabled": True, "dry_run": False, "preset": "lax", "ipv6_block_prefix": 64, "repeat_blocks": {"factor": 3},
                   "block_list": {"enabled": True},
                   "policies": {"auth_fortress": {"enabled": True, "min_severity": "HIGH", "cooldown_seconds": 1, "max_actions_per_min": 10, "actions": [action]}}}
    e = Engine({"auth_fortress": {}}, folder=tempfile.mkdtemp(dir=WORK), name="blocks",
               extra={"enforcement": enforcement, "collectors": {"enabled": True, "sources": [{"type": "auth", "log_path": log}]}})
    with e:
        status, body = e.api("GET", "/api/v1/blocks.txt")
        check(f"{ROW} empty list", status == 200 and str(body).strip() == "", f"before any block the list answers {status} and is empty")
        for turn, address, seconds in (("first", "2001:db8:5:6::10", 20), ("second", "2001:db8:5:6:a:b:c:77", 60)):
            guess(address)
            if not wait(blocked, 30):
                check(f"{ROW} {turn} block", False, f"no rule for {network6}: {brief(e.alerts())}")
                return
            since = time.monotonic()
            status, body = e.api("GET", "/api/v1/blocks.txt")
            check(f"{ROW} {turn} list", status == 200 and body.split() == [network6], f"the list for other firewalls answers {status}: {str(body).split()}")
            ended = wait(lambda: not blocked(), seconds + 30)
            lasted = time.monotonic() - since
            check(f"{ROW} {turn} block", ended and seconds - 5 <= lasted <= seconds + 20, f"{network6} was blocked for about {lasted:.0f} seconds, {seconds} expected")
        status, _ = e.api("GET", "/api/v1/blocks.txt", key="wrong")
        check(f"{ROW} list needs a key", status == 403, f"a wrong key gives {status}")


def body():
    try:
        network()
        servers()
        sensors()
        firewall()
        longer_blocks()
    finally:
        for process in RUNNING:
            if process.poll() is None:
                process.kill()


if __name__ == "__main__":
    run_row(ROW, body)
