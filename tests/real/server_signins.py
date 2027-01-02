"""Sign-ins of real databases and mail servers, and the logs of real containers.

PostgreSQL, MySQL, MariaDB and nginx run as containers. The engine reads what
they print from the files of Docker. Dovecot and Postfix run on the runner and
write /var/log/mail.log. A second engine gets sign-ins from rsyslog over TLS, with
the sender settings of docs/network-logs.md. Each server gets ordinary sign-ins first, which must
stay quiet, and then many wrong passwords and a right one from an address of its
own. That address must be in the alerts. The log of nginx is rotated by Docker,
and the container is replaced by a new one.

Vector and Fluent Bit send the log of rsyslog to the engine over HTTP, with the
settings of docs/connect-your-systems.md. OpenVPN from Ubuntu with PAM gets
connections from another network namespace. HAProxy stands in front of nginx.

Needs root on a CI runner, docker, openvpn, ONESEC_BIN and the images in *_IMAGE.
"""
import imaplib
import json
import os
import secrets
import smtplib
import socket
import subprocess
import sys
import tempfile
import time

from lib import Engine, check, free_port, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test installs accounts and changes mail servers. It runs only on a CI runner.")

ROW = "SERVER-SIGNINS"
RIGHT = "right-" + secrets.token_hex(8)
SERIOUS = ("MEDIUM", "HIGH", "CRITICAL")
TRIES = 14
NET = "onesec-lab"
MAIL = "198.51.100.1"
OFFICE = "198.51.100.5"

# name: (image, address of the server, of the attacker, environment, arguments, client)
DATABASES = {
    "postgres": ("POSTGRES_IMAGE", "203.0.113.10", "203.0.113.70", ["POSTGRES_PASSWORD"], ["-c", "log_connections=on"],
                 'PGCONNECT_TIMEOUT=5 PGPASSWORD="$P" psql -h {host} -U postgres -c "select 1"'),
    "mysql": ("MYSQL_IMAGE", "203.0.113.11", "203.0.113.71", ["MYSQL_ROOT_PASSWORD"], ["--log-error-verbosity=3", "--skip-name-resolve"],
              'MYSQL_PWD="$P" mysql --connect-timeout=5 -h {host} -u root -e "select 1"'),
    "mariadb": ("MARIADB_IMAGE", "203.0.113.12", "203.0.113.72", ["MARIADB_ROOT_PASSWORD"], ["--skip-name-resolve"],
                'MYSQL_PWD="$P" mariadb --skip-ssl --connect-timeout=5 -h {host} -u root -e "select 1"'),
}
WEB, WEB_VISITOR = "203.0.113.20", "203.0.113.80"
PROXY, PROXY_VISITOR = "203.0.113.21", "203.0.113.83"
VPN, VPN_OFFICE, VPN_GUESSER = "192.0.2.1", "192.0.2.5", "192.0.2.75"


def docker(*args, **kw):
    return sh("docker", *args, **kw)


def start_servers():
    docker("network", "create", "--subnet", "203.0.113.0/24", NET)
    for name, (image, host, _, env, args, client) in DATABASES.items():
        docker("run", "-d", "--name", "lab-" + name, "--log-driver", "json-file", "--network", NET, "--ip", host,
               *[part for key in env for part in ("-e", f"{key}={RIGHT}")], os.environ[image], *args)
    for name, (_, host, _, _, _, client) in DATABASES.items():
        def ready():
            return docker("exec", "-e", "P=" + RIGHT, "lab-" + name, "sh", "-c", client.format(host=host), check_exit=False).returncode == 0
        if not wait(ready, 180, 2):
            raise RuntimeError(f"{name} did not start: {docker('logs', '--tail', '40', 'lab-' + name, check_exit=False).stderr}")
    start_web()


def start_web():
    docker("run", "-d", "--name", "lab-web", "--log-driver", "json-file", "--log-opt", "max-size=20k", "--log-opt", "max-file=2",
           "--network", NET, "--ip", WEB, os.environ["NGINX_IMAGE"])


def sign_in(name, source, wrong, right=1):
    """Sign-ins from another computer: a container with its own address."""
    image, host, _, _, _, client = DATABASES[name]
    script = (f'for i in $(seq 1 {wrong}); do P=wrong$i; {client.format(host=host)}; done; '
              f'for i in $(seq 1 {right}); do P="$RIGHT"; {client.format(host=host)} || exit 9; done')
    docker("run", "--rm", "--network", NET, "--ip", source, "-e", "RIGHT=" + RIGHT, "--entrypoint", "sh", os.environ[image], "-c", script)


def visit(source, path, times=1, server=WEB):
    script = f"for i in $(seq 1 {times}); do wget -q -T 5 -O /dev/null 'http://{server}{path}'; done; true"
    docker("run", "--rm", "--network", NET, "--ip", source, "--entrypoint", "sh", os.environ["NGINX_IMAGE"], "-c", script)


def mail_servers():
    for address in (MAIL, OFFICE, "198.51.100.73", "198.51.100.74"):
        sh("ip", "addr", "add", address + "/32", "dev", "lo")
    sh("useradd", "--system", "--create-home", "--home-dir", "/srv/labmail", "labmail")
    with open("/etc/dovecot/lab.users", "w") as f:
        f.write(f"bob:{{PLAIN}}{RIGHT}\n")
    with open("/etc/dovecot/dovecot.conf", "w") as f:
        f.write("""protocols = imap
listen = *
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain login
auth_failure_delay = 1 secs
mail_location = maildir:/srv/labmail/%u
first_valid_uid = 1
passdb {
  driver = passwd-file
  args = /etc/dovecot/lab.users
}
userdb {
  driver = static
  args = uid=labmail gid=labmail home=/srv/labmail
}
service anvil {
  unix_listener anvil-auth-penalty {
    mode = 0
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
""")
    sh("postconf", "-e", "smtpd_sasl_auth_enable=yes", "smtpd_sasl_type=dovecot", "smtpd_sasl_path=private/auth",
       "inet_interfaces=all", "inet_protocols=ipv4", "mynetworks=127.0.0.0/8", "maillog_file=")
    for name in ("rsyslog", "dovecot", "postfix"):
        sh("systemctl", "restart", name)
    sh("logger", "-p", "mail.info", "-t", "lab", "start")
    if not wait(lambda: os.path.exists("/var/log/mail.log"), 20):
        raise RuntimeError("rsyslog writes no /var/log/mail.log")


class IMAP(imaplib.IMAP4):
    def __init__(self, source):
        self.source = source
        super().__init__(MAIL, 143, 20)

    def _create_socket(self, timeout):
        return socket.create_connection((self.host, self.port), timeout, (self.source, 0))


def imap(source, password):
    box = IMAP(source)
    try:
        box.login("bob", password)
        return True
    except imaplib.IMAP4.error:
        return False
    finally:
        box.shutdown()


def smtp(source, password):
    with smtplib.SMTP(MAIL, 25, "lab.example", 20, (source, 0)) as server:
        try:
            server.login("bob", password)
        except smtplib.SMTPAuthenticationError:
            return False
        server.sendmail("bob@lab.example", ["root@localhost"], "Subject: lab\r\n\r\nhello\r\n")
        return True


def from_address(engine, kind, address, module="auth_fortress"):
    return [a for a in engine.alerts(module, kind) if (a.get("metadata") or {}).get("source_ip") == address]


def guessed(engine, name, address, success):
    found = wait(lambda: from_address(engine, "brute_force", address), 60, 1)
    check(f"{ROW} {name} guessing", found, f"{TRIES} wrong passwords from {address}: {len(found)} alert(s)")
    if success:
        found = wait(lambda: from_address(engine, "post_bruteforce_login", address), 60, 1)
        check(f"{ROW} {name} success after guessing", found, f"then the right one: {len(found)} alert(s)")


def attack_web(engine, what, source):
    visit(source, "/search?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--")
    found = wait(lambda: from_address(engine, None, source, "injection_shield"), 60, 1)
    check(f"{ROW} nginx {what}", found, f"SQL injection from {source}: {len(found)} alert(s)")


def test():
    start_servers()
    mail_servers()
    sources = [{"type": "auth", "containers": ["lab-postgres", "lab-mysql", "lab-mariadb"]},
               {"type": "nginx", "containers": ["lab-web*"]},
               {"type": "auth", "log_path": "/var/log/mail.log"}]
    folder = tempfile.mkdtemp(prefix="signins-")
    with Engine({"auth_fortress": {}, "injection_shield": {}}, extra={"collectors": {"enabled": True, "sources": sources}}, folder=folder) as engine:
        time.sleep(3)
        for name in DATABASES:
            sign_in(name, "203.0.113.50", wrong=1, right=3)
        visit("203.0.113.50", "/", 3)
        opened = [imap(OFFICE, RIGHT), smtp(OFFICE, RIGHT)]
        time.sleep(8)
        serious = [a["title"] for a in engine.alerts() if a["severity"] in SERIOUS]
        rows = engine.get("/api/v1/status")["file_source_coverage"]["rows"]
        check(f"{ROW} ordinary sign-ins", not serious and all(opened) and all(row.get("lines") for row in rows),
              f"alerts {serious}, mail accepted {opened}, lines read {[row.get('lines') for row in rows]}")

        for name, (_, _, attacker, _, _, _) in DATABASES.items():
            sign_in(name, attacker, wrong=TRIES)
            guessed(engine, name, attacker, success=name == "postgres")  # the other two do not write accepted sign-ins
        for name, try_password, attacker in (("dovecot", imap, "198.51.100.73"), ("postfix", smtp, "198.51.100.74")):
            accepted = [try_password(attacker, f"wrong{i}") for i in range(TRIES)] + [try_password(attacker, RIGHT)]
            check(f"{ROW} {name} setup", accepted == [False] * TRIES + [True], f"only the last password was accepted: {accepted.count(True)}")
            guessed(engine, name, attacker, success=True)

        attack_web(engine, "first", WEB_VISITOR)
        visit("203.0.113.50", "/", 300)  # more than max-size, so that Docker starts new files
        container = docker("inspect", "-f", "{{.LogPath}}", "lab-web").stdout.strip()
        check(f"{ROW} nginx rotated", os.path.exists(container + ".1"), "Docker has started a new log file")
        attack_web(engine, "after rotation", "203.0.113.81")
        docker("rm", "-f", "lab-web")
        start_web()
        time.sleep(2)
        attack_web(engine, "in a new container", "203.0.113.82")


COLLECTOR = "1sec.example.internal"


def certificates(folder):
    """An authority, and a certificate of it for the engine."""
    at = lambda name: os.path.join(folder, name)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab authority", "-keyout", at("ca.key"), "-out", at("ca.pem"))
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + COLLECTOR, "-keyout", at("server.key"), "-out", at("server.csr"))
    with open(at("names"), "w") as f:
        f.write("subjectAltName=DNS:" + COLLECTOR)
    sh("openssl", "x509", "-req", "-in", at("server.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", "2",
       "-extfile", at("names"), "-out", at("server.pem"))
    return at("ca.pem"), at("server.pem"), at("server.key")


def guesses_over_tls(source):
    for i in range(TRIES):
        sh("logger", "-p", "auth.info", "-t", "sshd", f"Failed password for root from {source} port {50000 + i} ssh2")


def show_rsyslog(engine):
    for what in ("journalctl -u rsyslog --no-pager -n 40", "grep -a rsyslogd /var/log/syslog | tail -40", "dmesg | grep -i 'apparmor.*rsyslog' | tail -10"):
        print("$", what, subprocess.run(what, shell=True, capture_output=True, text=True, errors="replace").stdout, sep="\n")
    with open(engine.log, errors="replace") as f:
        print("engine:", "".join(line for line in f if "syslog" in line)[-4000:], sep="\n", flush=True)


def test_tls():
    folder = tempfile.mkdtemp(prefix="syslog-tls-")
    os.chmod(folder, 0o755)
    authority, certificate, key = certificates(folder)
    sh("cp", authority, "/etc/rsyslog.d/1sec-ca.pem")
    sh("chmod", "0644", "/etc/rsyslog.d/1sec-ca.pem")
    with open("/etc/hosts", "a") as f:
        f.write(f"127.0.0.1 {COLLECTOR}\n")
    port = free_port()
    syslog = {"enabled": True, "protocol": "tls", "host": "127.0.0.1", "tls_port": port, "tls_cert": certificate, "tls_key": key}
    with Engine({"auth_fortress": {}}, extra={"syslog": syslog}) as engine:
        def sender(peer):
            with open("/etc/rsyslog.d/10-lab-tls.conf", "w") as f:
                f.write(f'''global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/1sec-ca.pem")
if $programname == "sshd" then {{
  action(type="omfwd" target="{COLLECTOR}" port="{port}" protocol="tcp" TCP_Framing="octet-counted"
         StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
         StreamDriverPermittedPeers="{peer}")
}}
''')
            sh("systemctl", "restart", "rsyslog")
            time.sleep(2)

        # rsyslog must not send to a server with another name.
        sender("another.example.internal")
        guesses_over_tls("198.51.100.91")
        time.sleep(10)
        check(f"{ROW} syslog over TLS, wrong name", not from_address(engine, None, "198.51.100.91"), "rsyslog sends nothing to a server with another name")
        sender(COLLECTOR)
        guesses_over_tls("198.51.100.90")
        found = wait(lambda: from_address(engine, "brute_force", "198.51.100.90"), 60, 1)
        if not found:
            show_rsyslog(engine)
        check(f"{ROW} syslog over TLS", found, f"{TRIES} wrong passwords sent by rsyslog over TLS: {len(found or [])} alert(s)")


def haproxy():
    """HAProxy prints its log, with the settings of its own guide for containers."""
    folder = tempfile.mkdtemp(prefix="haproxy-")
    os.chmod(folder, 0o755)
    with open(os.path.join(folder, "haproxy.cfg"), "w") as f:
        f.write(f"""global
  log stdout format raw local0
defaults
  mode http
  log global
  option httplog
  timeout connect 5s
  timeout client 30s
  timeout server 30s
frontend shop
  bind :8080
  default_backend web
backend web
  server web1 {WEB}:80
""")
    docker("run", "-d", "--name", "lab-haproxy", "--log-driver", "json-file", "--network", NET, "--ip", PROXY, "-v", f"{folder}:/usr/local/etc/haproxy:ro", os.environ["HAPROXY_IMAGE"])
    with Engine({"injection_shield": {}}, extra={"collectors": {"enabled": True, "sources": [{"type": "haproxy", "containers": ["lab-haproxy"]}]}}) as engine:
        time.sleep(4)
        for path in ("/", "/search?q=Peter%27s+select+chairs+from+Norway", "/products?category=chairs&sort=price"):
            visit("203.0.113.50", path, server=PROXY + ":8080")
        row = lambda: engine.get("/api/v1/status")["file_source_coverage"]["rows"][0]
        read = wait(lambda: (row().get("lines") or 0) >= 3, 60, 1)
        time.sleep(3)
        check(f"{ROW} HAProxy ordinary", read and not engine.alerts("injection_shield"), f"{row().get('lines')} lines of ordinary requests, {len(engine.alerts('injection_shield'))} alerts")
        visit(PROXY_VISITOR, "/search?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", server=PROXY + ":8080")
        found = wait(lambda: from_address(engine, None, PROXY_VISITOR, "injection_shield"), 60, 1)
        check(f"{ROW} HAProxy attack", found, f"SQL injection from {PROXY_VISITOR}: {len(found)} alert(s)")


def shippers():
    """Two programs read the same log of rsyslog, each for an engine of its own."""
    folder = tempfile.mkdtemp(prefix="shippers-")
    log = "/var/log/onesec-lab-auth.log"
    with open("/etc/rsyslog.d/05-lab-auth.conf", "w") as f:
        f.write(f'if $programname == "sshd" and $msg contains "ssh2" then {log}\n')
    sh("systemctl", "restart", "rsyslog")
    sh("logger", "-p", "auth.info", "-t", "sshd", f"Accepted password for ana from {OFFICE} port 50000 ssh2")
    if not wait(lambda: os.path.exists(log), 20):
        raise RuntimeError("rsyslog writes no " + log)
    os.chmod(log, 0o644)
    engines = {name: Engine({"auth_fortress": {}}, name=name) for name in ("vector", "fluent-bit")}
    keys = os.path.join(folder, "keys")
    os.makedirs(keys)
    with open(os.path.join(keys, "onesec"), "w") as f:
        f.write(engines["vector"].key)
    with open(os.path.join(folder, "vector.yaml"), "w") as f:
        f.write(f"""data_dir: /tmp
secret:
  keys: {{type: directory, path: /etc/lab/keys}}
sources:
  auth: {{type: file, include: ["{log}"]}}
sinks:
  onesec:
    type: http
    inputs: [auth]
    uri: http://127.0.0.1:{engines["vector"].port}/api/v1/events/lines
    auth: {{strategy: bearer, token: "SECRET[keys.onesec]"}}
    encoding: {{codec: json}}
    batch: {{max_bytes: 900000, max_events: 5000}}
""")
    with open(os.path.join(folder, "fluent-bit.yaml"), "w") as f:
        f.write(f"""pipeline:
  inputs:
    - {{name: tail, path: {log}, read_from_head: true, buffer_chunk_size: 256k, buffer_max_size: 256k}}
  outputs:
    - name: http
      match: "*"
      host: 127.0.0.1
      port: {engines["fluent-bit"].port}
      uri: /api/v1/events/lines
      format: json_lines
      header:
        - Authorization Bearer ${{ONESEC_API_KEY}}
""")
    for root, folders, names in os.walk(folder):
        for name in folders + names + ["."]:
            os.chmod(os.path.join(root, name), 0o755)
    places = ["--network", "host", "-v", "/var/log:/var/log:ro", "-v", f"{folder}:/etc/lab:ro"]
    try:
        for e in engines.values():
            e.start()
        docker("run", "-d", "--name", "lab-vector", *places, os.environ["VECTOR_IMAGE"], "--config", "/etc/lab/vector.yaml", timeout=300)
        docker("run", "-d", "--name", "lab-fluent-bit", *places, "-e", "ONESEC_API_KEY=" + engines["fluent-bit"].key, os.environ["FLUENT_BIT_IMAGE"],
               "/fluent-bit/bin/fluent-bit", "-c", "/etc/lab/fluent-bit.yaml", timeout=300)
        sh("logger", "-p", "auth.info", "-t", "sshd", f"Failed password for ana from {OFFICE} port 50001 ssh2")
        sh("logger", "-p", "auth.info", "-t", "sshd", f"Accepted password for ana from {OFFICE} port 50002 ssh2")

        def seen(engine, address):
            done = sh(os.environ["ONESEC_BIN"], "events", "search", "--ip", address, "--since", "1h", "--json", "--config", engine.path, env=engine.env())
            # An alert leaves an event of its own, so only the sign-ins count.
            return sum(e["type"] in ("auth_failure", "auth_success", "login_failure", "login_success") for e in json.loads(done.stdout)["events"])
        for name, e in engines.items():
            arrived = wait(lambda: seen(e, OFFICE) >= 3, 60, 2)
            # runtime_watcher looks at the runner itself, not at these lines.
            loud = [a["title"] for a in e.alerts() if a["severity"] in SERIOUS and a["module"] != "runtime_watcher"]
            print(f"about the runner: {sorted({a['description'][:220] for a in e.alerts('runtime_watcher') if a['severity'] in SERIOUS})}", flush=True)
            if not arrived:
                done = docker("logs", "--tail", "40", "lab-" + name, check_exit=False)
                print(f"--- {name}\n{(done.stdout + done.stderr)[-3000:]}", flush=True)
            check(f"{ROW} {name} ordinary", arrived and not loud and seen(e, OFFICE) == 3, f"{seen(e, OFFICE)} of 3 lines arrived once; alerts {loud}")
        guesses_over_tls("198.51.100.92")
        for name, e in engines.items():
            found = wait(lambda: from_address(e, "brute_force", "198.51.100.92"), 60, 1)
            check(f"{ROW} {name} guessing", found, f"{TRIES} wrong passwords sent by {name}: {len(found or [])} alert(s)")
    finally:
        for e in engines.values():
            e.stop()
        docker("rm", "-f", "lab-vector", "lab-fluent-bit", check_exit=False)


def vpn():
    """OpenVPN of Ubuntu, and a computer behind a cable of its own."""
    folder, log = tempfile.mkdtemp(prefix="vpn-"), "/var/log/onesec-openvpn.log"
    at = lambda name: os.path.join(folder, name)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab authority", "-keyout", at("ca.key"), "-out", at("ca.pem"))
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=vpn.lab.example", "-keyout", at("server.key"), "-out", at("server.csr"))
    sh("openssl", "x509", "-req", "-in", at("server.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", "2", "-out", at("server.pem"))
    sh("useradd", "-M", "-s", "/usr/sbin/nologin", "labvpn")
    sh("chpasswd", input=f"labvpn:{RIGHT}\n")
    sh("ip", "netns", "add", "home")
    sh("ip", "link", "add", "vpn0", "type", "veth", "peer", "name", "vpn1", "netns", "home")
    sh("ip", "addr", "add", VPN + "/24", "dev", "vpn0")
    sh("ip", "link", "set", "vpn0", "up")
    for address in (VPN_OFFICE, VPN_GUESSER):
        sh("ip", "-n", "home", "addr", "add", address + "/24", "dev", "vpn1")
    sh("ip", "-n", "home", "link", "set", "vpn1", "up")
    plugin = sh("bash", "-c", "ls /usr/lib/*/openvpn/plugins/openvpn-plugin-auth-pam.so").stdout.strip()
    server = subprocess.Popen(["openvpn", "--local", VPN, "--port", "1194", "--proto", "udp", "--dev", "tun", "--server", "10.98.0.0", "255.255.255.0",
                               "--ca", at("ca.pem"), "--cert", at("server.pem"), "--key", at("server.key"), "--dh", "none", "--verify-client-cert", "none",
                               "--username-as-common-name", "--duplicate-cn", "--plugin", plugin, "login", "--keepalive", "10", "60", "--verb", "3", "--log", log])

    def connect(source, password):
        with open(at("login"), "w") as f:
            f.write(f"labvpn\n{password}\n")
        os.chmod(at("login"), 0o600)
        done = sh("ip", "netns", "exec", "home", "timeout", "20", "openvpn", "--client", "--remote", VPN, "1194", "udp", "--local", source, "--lport", str(free_port()),
                  "--dev", "tun", "--ca", at("ca.pem"), "--auth-user-pass", at("login"), "--auth-retry", "none", "--connect-retry-max", "1", "--verb", "3", check_exit=False)
        if "Initialization Sequence Completed" in done.stdout:
            return True
        if "AUTH_FAILED" in done.stdout:
            return False
        raise RuntimeError("the VPN client got no answer: " + (done.stdout + done.stderr)[-1500:])

    try:
        if not wait(lambda: os.path.exists(log) and "Initialization Sequence Completed" in open(log, errors="replace").read(), 30):
            raise RuntimeError("OpenVPN did not start: " + (open(log, errors="replace").read()[-1500:] if os.path.exists(log) else "no log"))
        with Engine({"auth_fortress": {}}, extra={"collectors": {"enabled": True, "sources": [{"type": "auth", "log_path": log}]}}) as engine:
            time.sleep(3)
            usual = [connect(VPN_OFFICE, "a typing mistake"), connect(VPN_OFFICE, RIGHT)]
            time.sleep(5)
            loud = [a["title"] for a in engine.alerts() if a["severity"] in SERIOUS]
            check(f"{ROW} openvpn ordinary", usual == [False, True] and not loud, f"one wrong and one right password: {usual}, alerts {loud}")
            accepted = [connect(VPN_GUESSER, f"wrong{i}") for i in range(TRIES)]
            check(f"{ROW} openvpn setup", not any(accepted), f"{TRIES} wrong passwords were refused")
            found = wait(lambda: from_address(engine, "brute_force", VPN_GUESSER) + from_address(engine, "slow_brute_force", VPN_GUESSER), 60, 1)
            check(f"{ROW} openvpn guessing", found, f"{TRIES} wrong passwords from {VPN_GUESSER}: {[a['type'] for a in found]}")
            if connect(VPN_GUESSER, RIGHT) is not True:
                raise RuntimeError("the right password was refused")
            found = wait(lambda: from_address(engine, "post_bruteforce_login", VPN_GUESSER), 60, 1)
            check(f"{ROW} openvpn success after guessing", found, f"then the right one: {len(found)} alert(s)")
            if not found:
                print(open(log, errors="replace").read()[-3000:], flush=True)
    finally:
        server.terminate()
        sh("ip", "netns", "del", "home", check_exit=False)


def everything():
    for part in (test, haproxy, shippers, test_tls, vpn):
        try:
            part()
        except Exception as error:  # one part must not hide the others
            check(f"{ROW} {part.__name__}", False, f"did not finish: {type(error).__name__}: {str(error)[:900]}")


run_row(ROW, everything)
