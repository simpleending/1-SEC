"""JOURNAL: real ssh, sudo and su sign-ins read from the systemd journal.

Usage: out_journal.py main|old|servers. Runs as root on a throwaway system with systemd,
sshd, sudo, sshpass and iproute2, and without /var/log/auth.log and secure.
Sign-ins come from a second network namespace, so the engine sees a real peer
address. Everything is a dry run. "old" waits out the 10 minute age limit.
"servers" reads the sign-ins of Postfix, Dovecot, PostgreSQL, MariaDB, OpenVPN
and an FTP server instead, which also have to be installed.
"""
import base64
import glob
import json
import os
import pty
import secrets
import subprocess
import sys
import tempfile
import threading
import time

from lib import BIN, Engine, check, run_row, sh, wait

MODE = sys.argv[1]
ROW = "JOURNAL-" + os.environ.get("JOURNAL_SYSTEM", "host")
SERVER = "203.0.113.1"
LIVE, OLD, STOPPED, AUTO = "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.6"
FORGED = ("203.0.113.50", "203.0.113.51", "203.0.113.52", "203.0.113.53", "forged")
USER, OTHER = "jtest", "jother"
PASSWORD = "Pw1-" + secrets.token_urlsafe(18)
GUESSES = 12  # the documented max_failures_per_minute is 10


def prepare():
    for user in (USER, OTHER):
        sh("useradd", "-m", "-s", "/bin/bash", user)
        sh("chpasswd", input=f"{user}:{PASSWORD}\n")
    with open("/etc/sudoers.d/zz-jtest", "w") as f:
        f.write(f"{USER} ALL=(ALL) PASSWD: ALL\n")
    os.chmod("/etc/sudoers.d/zz-jtest", 0o440)
    unit = "sshd" if sh("systemctl", "cat", "sshd.service", check_exit=False).returncode == 0 else "ssh"
    os.makedirs("/etc/ssh/sshd_config.d", exist_ok=True)
    os.makedirs("/run/sshd", exist_ok=True)
    sh("ssh-keygen", "-A")
    settings = "PasswordAuthentication yes\nUsePAM yes\nMaxStartups 100:30:200\n"
    drop = "/etc/ssh/sshd_config.d/00-journal-test.conf"
    for extra in ("PerSourcePenalties no\n", ""):  # OpenSSH 9.8 and later would refuse repeated failures
        with open(drop, "w") as f:
            f.write(settings + extra)
        if sh("sshd", "-t", check_exit=False).returncode == 0:
            break
    sh("systemctl", "restart", unit)
    if os.path.exists("/run/nologin"):
        os.unlink("/run/nologin")
    sh("ip", "netns", "add", "far")
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", "far")
    sh("ip", "addr", "add", SERVER + "/24", "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    for address in (LIVE, OLD, STOPPED, AUTO):
        sh("ip", "netns", "exec", "far", "ip", "addr", "add", address + "/24", "dev", "veth1")
    sh("ip", "netns", "exec", "far", "ip", "link", "set", "veth1", "up")
    print(sh("ssh", "-V", check_exit=False).stderr.strip() + "; " + sh("journalctl", "--version").stdout.splitlines()[0], flush=True)


def ssh(source, password, command="true", user=USER):
    return sh("ip", "netns", "exec", "far", "sshpass", "-p", password, "ssh", "-o", "StrictHostKeyChecking=no",
              "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=password",
              "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-b", source,
              f"{user}@{SERVER}", command, check_exit=False, timeout=40)


def fail_sign_ins(source, count):
    for _ in range(count):
        done = ssh(source, "wrong-" + secrets.token_hex(4))
        if done.returncode == 0 or "Permission denied" not in done.stderr:
            raise RuntimeError(f"sshd did not refuse a wrong password from {source}: "
                               f"exit {done.returncode}: {done.stderr[-400:]}")


def engine_with_journal(folder, **settings):
    return Engine({"auth_fortress": {}, "runtime_watcher": {"process_monitor": False, "realtime_enabled": False}},
                  folder=folder, extra={"collectors": {"enabled": True, "sources": [{"type": "journald", **settings}]},
                                        "archive": {"enabled": True, "dir": os.path.join(folder, "archive"), "compress": False}})


def collected(engine):
    """Events the journal reader made, read from the engine's own archive."""
    found = {}
    for path in glob.glob(os.path.join(engine.folder, "archive", "*")):
        with open(path, "rb") as f:
            for line in f:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                event = record.get("data") or {}
                if record.get("type") == "event" and str(event.get("source", "")).startswith("collector:"):
                    event["line"] = base64.b64decode(event.get("raw_data") or "").decode("utf-8", "replace")
                    found[event["id"]] = event
    return list(found.values())


def lines(engine, *parts):
    return [e for e in collected(engine) if all(p in e["line"] for p in parts)]


def failed_from(engine, address):
    return lines(engine, f"Failed password for {USER} from {address} ")


def blocks(engine, address):
    records = engine.get("/api/v1/enforce/history?limit=1000").get("records") or []
    return [r for r in records if r.get("action") == "block_ip" and r.get("target") == address]


def alerts_naming(engine, text):
    return [a for a in engine.alerts() if text in json.dumps(a)]


class Untouched(Engine):
    """`1sec up` for a person without a settings file."""

    def __init__(self):
        super().__init__(folder=tempfile.mkdtemp(prefix="untouched-"))
        self.port = 1780  # the documented default

    def start(self, must_start=True):
        # The start screen is written only to a terminal, so the engine gets one.
        master, terminal = pty.openpty()
        with open(self.log, "ab") as log:
            self.proc = subprocess.Popen([BIN, "up", "--watch-only", "--no-color"], stdout=terminal, stderr=log,
                                         env=self.env(), cwd=self.folder)
        os.close(terminal)

        def copy():
            with open(self.log, "ab", buffering=0) as log:
                try:
                    while data := os.read(master, 4096):
                        log.write(data)
                except OSError:
                    pass  # the engine ended

        threading.Thread(target=copy, daemon=True).start()

        def ready():
            try:
                return self.api("GET", "/health")[0] == 200
            except OSError:
                return False

        if not wait(ready, 90):
            raise RuntimeError("1sec up did not become ready: " + self.tail())


def without_settings():
    engine = Untouched()
    with engine:
        time.sleep(3)
        screen = engine.tail(20000)
        said = [l.strip() for l in screen.splitlines() if "Sign-ins" in l]
        check(f"{ROW}-picked-by-itself", any("from the systemd journal" in l for l in said),
              f"`1sec up` without a settings file says: {said or screen[-600:]}")
        fail_sign_ins(AUTO, GUESSES)
        wait(lambda: alerts_naming(engine, AUTO) and blocks(engine, AUTO), 30)
        found, held = alerts_naming(engine, AUTO), blocks(engine, AUTO)
        check(f"{ROW}-untouched-alert", found and held and all(r["status"] == "DRY_RUN" for r in held),
              f"{GUESSES} wrong ssh passwords: {sorted({a['title'] for a in found})}, block records {[r['status'] for r in held]}")


FORGE = r"""
line() { echo "Failed password for root from $1 port 4242 ssh2"; }
for i in 1 2 3 4 5 6 7 8; do
  for tag in sshd sshd-session; do
    logger -p auth.info -t $tag "$(line 203.0.113.50)"; logger -p authpriv.info -t $tag "$(line 203.0.113.50)"
  done
  line 203.0.113.51 | systemd-cat -t sshd
  printf 'MESSAGE=%s\nSYSLOG_FACILITY=10\nPRIORITY=6\nSYSLOG_IDENTIFIER=sshd\n_COMM=sshd\n_EXE=/usr/sbin/sshd\n_UID=0\n' "$(line 203.0.113.52)" | logger --journald
done
logger -p authpriv.notice -t sudo "forged : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/forged-logger"
logger -p authpriv.notice -t su "FAILED SU (to root) forged on pts/0"
printf 'forged : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/forged-cat\n' | systemd-cat -t sudo
printf 'FAILED SU (to root) forged on pts/1\n' | systemd-cat -t su
# Programs that stay alive and are even called sshd and sudo, outside the system folders.
mkdir -p /tmp/forge-$$ && cp "$(command -v logger)" /tmp/forge-$$/sshd && cp "$(command -v logger)" /tmp/forge-$$/sudo
{ for i in 1 2 3 4 5 6 7 8; do line 203.0.113.53; done; sleep 4; } | /tmp/forge-$$/sshd -p authpriv.info -t sshd
{ echo "forged : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/forged-copy"; sleep 4; } | /tmp/forge-$$/sudo -p authpriv.notice -t sudo
"""


def forged(engine):
    since = f"@{int(time.time()) - 1}"
    done = sh("runuser", "-u", OTHER, "--", "bash", "-c", FORGE, check_exit=False, cwd="/")
    time.sleep(6)
    in_journal = sh("journalctl", "--since", since, "--no-pager", "-o", "cat", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10").stdout
    reached = sum(1 for l in in_journal.splitlines() if any(mark in l for mark in FORGED))
    # A genuine failure after the forged ones shows that the reader got that far.
    before = len(failed_from(engine, LIVE))
    fail_sign_ins(LIVE, 1)
    wait(lambda: len(failed_from(engine, LIVE)) > before, 20)
    bad = [e["line"] for e in collected(engine) if any(mark in e["line"] for mark in FORGED)]
    named = [a["title"] for mark in FORGED for a in alerts_naming(engine, mark)]
    acted = [mark for mark in FORGED if blocks(engine, mark)]
    log = engine.tail(200000)
    check(f"{ROW}-forged", done.returncode == 0 and reached >= 40 and len(failed_from(engine, LIVE)) > before
          and not bad and not named and not acted and "were not trusted" in log,
          f"a user without rights wrote forged sshd, sudo and su records; {reached} are in the journal's auth facilities: "
          f"{len(bad)} events, alerts {named[:3]}, blocks {acted}, engine log counts them: {'were not trusted' in log} "
          f"{bad[:2]} {done.stderr[-300:]}")


def main_checks():
    without_settings()
    folder = tempfile.mkdtemp(prefix="journal-")
    engine = engine_with_journal(folder)
    with engine:
        time.sleep(2)
        fail_sign_ins(LIVE, GUESSES)
        wait(lambda: len(failed_from(engine, LIVE)) >= GUESSES, 30)
        failures = failed_from(engine, LIVE)
        check(f"{ROW}-ssh-failed", len(failures) == GUESSES and all(
            e["type"] == "auth_failure" and e.get("source_ip") == LIVE and e["details"].get("username") == USER for e in failures),
            f"{GUESSES} wrong passwords: {len(failures)} events, {sorted({(e['type'], e.get('source_ip')) for e in failures})}")
        inner = (f"echo {PASSWORD} | sudo -S -k /usr/bin/id -u; echo wrong-sudo | sudo -S -k /usr/bin/id -G; "
                 f"echo {PASSWORD} | su {OTHER} -c 'id'; echo wrong-su | su {OTHER} -c id; true")
        done = ssh(LIVE, PASSWORD, inner)
        wait(lambda: lines(engine, f"Accepted password for {USER} from {LIVE}") and lines(engine, "su", "session opened"), 30)
        time.sleep(4)
        ok = lines(engine, f"Accepted password for {USER} from {LIVE}")
        check(f"{ROW}-ssh-succeeded", done.returncode == 0 and len(ok) == 1 and ok[0]["type"] == "auth_success"
              and ok[0].get("source_ip") == LIVE and ok[0]["details"].get("username") == USER,
              f"one real sign-in: {[(e['type'], e.get('source_ip'), e['details'].get('username')) for e in ok]}")
        ran = [e for e in lines(engine, " sudo", "COMMAND=/usr/bin/id -u") if e["type"] == "privilege_change"]
        refused = [e for e in lines(engine, " sudo", "incorrect password attempt", "COMMAND=/usr/bin/id -G")]
        check(f"{ROW}-sudo", len(ran) == 1 and ran[0]["details"].get("username") == USER
              and len(refused) == 1 and refused[0]["type"] == "auth_failure",
              f"sudo run {[(e['type'], e['details'].get('command_line')) for e in ran]}, "
              f"wrong sudo password {[(e['type'], e['details'].get('action')) for e in refused]}")
        su = [e for e in collected(engine) if " su[" in e["line"] or " su:" in e["line"]]
        opened = [e for e in su if "session opened" in e["line"] and e["type"] == "auth_success"]
        denied = [e for e in su if e["type"] == "auth_failure"]
        check(f"{ROW}-su", opened and denied, f"su: {len(opened)} opened sessions, {len(denied)} failures: {[e['line'][-90:] for e in su][:6]}")
        wait(lambda: alerts_naming(engine, LIVE) and blocks(engine, LIVE), 20)
        found, held = alerts_naming(engine, LIVE), blocks(engine, LIVE)
        check(f"{ROW}-alert", any("Brute Force" in a["title"] for a in found) and held and all(r["status"] == "DRY_RUN" for r in held),
              f"alerts {sorted({a['title'] for a in found})}, block records {[r['status'] for r in held]}")
        forged(engine)
        time.sleep(3)
        count = len(collected(engine))
        live = len(failed_from(engine, LIVE))

    fail_sign_ins(STOPPED, 3)
    time.sleep(3)
    with engine:
        wait(lambda: len(failed_from(engine, STOPPED)) >= 3, 30)
        time.sleep(5)
        read = failed_from(engine, STOPPED)
        check(f"{ROW}-read-after-restart", len(read) == 3 and len(failed_from(engine, LIVE)) == live
              and not any(e.get("observation_only") for e in read),
              f"3 wrong passwords while stopped: {len(read)} events after the start; earlier sign-ins {live} -> "
              f"{len(failed_from(engine, LIVE))}; marked observation only {[bool(e.get('observation_only')) for e in read]}")
        total = len(collected(engine))
    with engine:
        time.sleep(6)
        check(f"{ROW}-restart-once", len(collected(engine)) == total,
              f"a second restart with nothing new: {total} events before, {len(collected(engine))} after (first run {count})")
    print("\n".join(l for l in engine.tail(60000).splitlines() if "journal" in l.lower())[-3000:], flush=True)


def old_entries():
    engine = engine_with_journal(tempfile.mkdtemp(prefix="journal-old-"))
    with engine:
        time.sleep(3)
    fail_sign_ins(OLD, GUESSES)
    print("waiting 10.5 minutes so that the journal's records are old", flush=True)
    time.sleep(630)
    with engine:
        wait(lambda: len(failed_from(engine, OLD)) >= GUESSES and alerts_naming(engine, OLD), 40)
        time.sleep(8)
        read, found, held = failed_from(engine, OLD), alerts_naming(engine, OLD), blocks(engine, OLD)
        check(f"{ROW}-old-read", len(read) == GUESSES and all(e.get("observation_only") and e["details"].get("logged_at") for e in read),
              f"{GUESSES} wrong passwords 10.5 minutes old: {len(read)} events, observation only "
              f"{sum(bool(e.get('observation_only')) for e in read)}, with logged_at {sum('logged_at' in e['details'] for e in read)}")
        check(f"{ROW}-old-no-block", found and not held and all(a.get("observation_only") for a in found),
              f"alerts {[(a['title'], a.get('observation_only', False)) for a in found]}, block records {[r['status'] for r in held]}")
        fail_sign_ins(LIVE, GUESSES)
        wait(lambda: blocks(engine, LIVE), 30)
        check(f"{ROW}-old-control", blocks(engine, LIVE),
              f"the same sign-ins when fresh do reach the response engine: {[r['status'] for r in blocks(engine, LIVE)]}")


OFFICE = "203.0.113.10"
FTP = "vsftpd" if os.path.exists("/usr/sbin/vsftpd") else "proftpd"
# program: the address that guesses, and the name that the server writes down
SERVERS = {"postfix": ("203.0.113.11", USER), "dovecot": ("203.0.113.12", USER), "postgresql": ("203.0.113.13", USER),
           "mysql": ("203.0.113.14", USER), "openvpn": ("203.0.113.15", None), FTP: ("203.0.113.16", USER)}
# These write a line for a sign-in that worked, with the address.
SAY_ACCEPTED = ("postfix", "dovecot", "postgresql", "openvpn", "vsftpd")
CLIENT = """
import ftplib, imaplib, smtplib, sys
kind, server, user, password = sys.argv[1:]
try:
    if kind == "dovecot":
        imaplib.IMAP4(server, 143, 30).login(user, password)
    elif kind == "postfix":
        with smtplib.SMTP(server, 25, "lab.example", 30) as s:
            s.login(user, password)
            s.sendmail("jtest@lab.example", ["root@localhost"], "Subject: lab\\r\\n\\r\\nhello\\r\\n")
    else:
        ftplib.FTP(server, user, password, timeout=30).quit()
except (imaplib.IMAP4.error, smtplib.SMTPAuthenticationError, ftplib.error_perm) as problem:
    sys.exit("refused: %s" % problem)
"""


def add(path, text):
    with open(path, "a") as f:
        f.write(text)


def start_servers():
    add("/etc/dovecot/dovecot.conf", """
ssl = no
auth_allow_cleartext = yes
auth_failure_delay = 1 secs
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
       "inet_interfaces=all", "inet_protocols=ipv4", "mynetworks=127.0.0.0/8", "myhostname=lab.example")
    # Both databases get the settings with which they write to the journal and not into a file of their own.
    mysql = "/etc/mysql/conf.d" if os.path.isdir("/etc/mysql/conf.d") else "/etc/my.cnf.d"
    for path in glob.glob(mysql + "/*.cnf"):
        sh("sed", "-i", "/^log.error/d", path)
    add(mysql + "/zz-lab.cnf", "[mysqld]\nbind-address=0.0.0.0\nskip-name-resolve\n")
    for path in glob.glob("/etc/mysql/mariadb.conf.d/*.cnf"):
        sh("sed", "-i", "/^bind-address/d", path)
    if os.path.isdir("/var/lib/pgsql"):
        if not os.path.exists("/var/lib/pgsql/data/PG_VERSION"):
            sh("postgresql-setup", "--initdb")
        postgres = "/var/lib/pgsql/data"
    else:
        postgres = glob.glob("/etc/postgresql/*/main")[0]
    add(postgres + "/postgresql.conf", "\nlisten_addresses = '*'\nlog_connections = on\nlog_destination = 'syslog'\n")
    add(postgres + "/pg_hba.conf", "\nhost all all 203.0.113.0/24 scram-sha-256\n")
    if FTP == "proftpd":
        sh("sed", "-i", "s/^SystemLog/#&/", "/etc/proftpd/proftpd.conf")
    else:
        conf = "/etc/vsftpd/vsftpd.conf" if os.path.exists("/etc/vsftpd/vsftpd.conf") else "/etc/vsftpd.conf"
        add(conf, "\nsyslog_enable=YES\n")
    vpn = "/etc/openvpn/server"
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab", "-addext", "subjectAltName=DNS:lab",
       "-keyout", vpn + "/lab.key", "-out", vpn + "/lab.crt")
    add(vpn + "/check.sh", f"#!/bin/sh\ntest \"$(sed -n 2p \"$1\")\" = '{PASSWORD}'\n")
    os.chmod(vpn + "/check.sh", 0o755)
    add(vpn + "/lab.conf", f"""local {SERVER}
port 1194
proto udp
dev tun
server 10.99.0.0 255.255.255.0
ca lab.crt
cert lab.crt
key lab.key
dh none
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify {vpn}/check.sh via-file
""")
    for unit in ("dovecot", "postfix", "mariadb", "postgresql", FTP, "openvpn-server@lab"):
        if sh("systemctl", "restart", unit, check_exit=False).returncode:
            raise RuntimeError(unit + " did not start: " + sh("journalctl", "-u", unit, "-n", "30", "--no-pager", check_exit=False).stdout)
    time.sleep(3)
    sh("mariadb", "-e", f"CREATE USER '{USER}'@'%' IDENTIFIED BY '{PASSWORD}'")
    sh("runuser", "-u", "postgres", "--", "psql", "-c", f"CREATE ROLE {USER} LOGIN PASSWORD '{PASSWORD}'", cwd="/")


def sign_in(server, source, password):
    """One sign-in from another computer. True when the server let it in."""
    sh("ip", "-n", "far", "route", "replace", SERVER + "/32", "dev", "veth1", "src", source)
    far = ("ip", "netns", "exec", "far")
    if server == "postgresql":
        done = sh(*far, "env", "PGSSLMODE=disable", "PGPASSWORD=" + password, "psql", "-h", SERVER, "-U", USER, "-d", "postgres", "-c", "select 1", check_exit=False, timeout=40)
        refused = "authentication failed" in done.stderr
    elif server == "mysql":
        done = sh(*far, "mariadb", "--skip-ssl", "-h", SERVER, "-u", USER, "-p" + password, "-e", "select 1", check_exit=False, timeout=40)
        refused = "Access denied" in done.stderr
    elif server == "openvpn":
        with open("/run/vpn-login", "w") as f:
            f.write(f"{USER}\n{password}\n")
        os.chmod("/run/vpn-login", 0o600)
        done = sh(*far, "timeout", "8", "openvpn", "--client", "--dev", "null", "--proto", "udp", "--remote", SERVER, "1194", "--nobind",
                  "--ca", "/etc/openvpn/server/lab.crt", "--auth-user-pass", "/run/vpn-login", "--ifconfig-noexec", "--route-noexec",
                  "--connect-retry-max", "1", "--auth-retry", "none", check_exit=False, timeout=40)
        refused = "AUTH_FAILED" in done.stdout
        if "Initialization Sequence Completed" in done.stdout:
            return True
    else:
        done = sh(*far, "python3", "-c", CLIENT, server, SERVER, USER, password, check_exit=False, timeout=60)
        refused = "refused: " in done.stderr
    if done.returncode and not refused:
        raise RuntimeError(f"{server} gave no clear answer: {done.returncode} {done.stdout[-400:]} {done.stderr[-400:]}")
    return not refused  # openvpn ends with 0 after a refusal too


def of_server(engine, server, address, kind="auth_failure"):
    return [e for e in collected(engine) if e["type"] == kind and e.get("source_ip") == address and e["details"].get("service") == server]


FORGE_SERVERS = r"""
post="warning: unknown[203.0.113.50]: SASL PLAIN authentication failed: wrong, sasl_username=forged"
dove="imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<forged>, method=PLAIN, rip=203.0.113.51, lip=203.0.113.1, session=<x>"
maria="$(date '+%Y-%m-%d %H:%M:%S') 5 [Warning] Access denied for user 'forged'@'203.0.113.52' (using password: YES)"
mkdir -p /tmp/forge-$$ && cp "$(command -v logger)" /tmp/forge-$$/smtpd && cp "$(command -v logger)" /tmp/forge-$$/log
for i in $(seq 12); do
  logger -p mail.info -t postfix/smtpd "$post"; logger -p authpriv.info -t dovecot "$dove"
  printf '%s\n' "$maria" | systemd-cat -t mariadbd
  printf 'MESSAGE=%s\nSYSLOG_FACILITY=10\nSYSLOG_IDENTIFIER=dovecot\n_COMM=log\n_UID=0\n' "$dove" | logger --journald
done
{ for i in $(seq 12); do echo "$post"; done; sleep 4; } | /tmp/forge-$$/smtpd -p mail.info -t postfix/smtpd
{ for i in $(seq 12); do echo "$dove"; done; sleep 4; } | /tmp/forge-$$/log -p mail.info -t dovecot
"""


def server_checks():
    for address in [OFFICE] + [address for address, _ in SERVERS.values()]:
        sh("ip", "netns", "exec", "far", "ip", "addr", "add", address + "/24", "dev", "veth1")
    start_servers()
    engine = engine_with_journal(tempfile.mkdtemp(prefix="journal-servers-"), programs=list(SERVERS))
    with engine:
        time.sleep(3)
        for server in SERVERS:
            answers = [sign_in(server, OFFICE, p) for p in ("wrong-1", PASSWORD, PASSWORD, PASSWORD)]
            check(f"{ROW} {server} ready", answers == [False, True, True, True], f"one wrong and three right passwords: {answers}")
        wait(lambda: all(of_server(engine, server, OFFICE) for server in SERVERS), 30)
        time.sleep(3)
        quiet = [a["title"] for a in engine.alerts() if a["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
        check(f"{ROW} servers ordinary day", not quiet, f"alerts after one typing mistake at each server: {quiet}")
        for server, (address, name) in SERVERS.items():
            answers = [sign_in(server, address, f"wrong-{i}") for i in range(GUESSES)]
            wait(lambda: len(of_server(engine, server, address)) >= GUESSES, 30)
            time.sleep(2)
            failures = of_server(engine, server, address)
            names = {e["details"].get("username") for e in failures}
            check(f"{ROW} {server} refused", not any(answers) and len(failures) == GUESSES and names == {name},
                  f"{GUESSES} wrong passwords from {address}: {len(failures)} events, names {names}")
            wait(lambda: alerts_naming(engine, address), 20)
            found = alerts_naming(engine, address)
            check(f"{ROW} {server} alert", any("Brute Force" in a["title"] for a in found), f"alerts {sorted({a['title'] for a in found})}")
            if server in SAY_ACCEPTED:
                right = of_server(engine, server, OFFICE, "auth_success")
                check(f"{ROW} {server} accepted", len(right) == 3 and {e["details"].get("username") for e in right} == {USER},
                      f"3 right passwords: {len(right)} events, names {({e['details'].get('username') for e in right})}")
        done = sh("runuser", "-u", OTHER, "--", "bash", "-c", FORGE_SERVERS, check_exit=False, cwd="/")
        before = len(of_server(engine, "dovecot", OFFICE))
        sign_in("dovecot", OFFICE, "wrong-9")  # shows that the reader got this far
        reached = wait(lambda: len(of_server(engine, "dovecot", OFFICE)) > before, 30)
        bad = [e["line"] for e in collected(engine) if "forged" in e["line"] or str(e.get("source_ip")) in FORGED]
        check(f"{ROW} servers forged", done.returncode == 0 and reached and not bad and "were not trusted" in engine.tail(200000),
              f"lines of a user without rights in the name of three servers: {len(bad)} became events {bad[:2]} {done.stderr[-300:]}")
        row = engine.get("/api/v1/status")["file_source_coverage"]["rows"][0]
        check(f"{ROW} servers coverage", row.get("lines", 0) > 100, f"what the engine says about the source: {row}")


def main():
    for path in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.lexists(path):
            raise RuntimeError(f"{path} exists; this test needs it absent")
    prepare()
    {"main": main_checks, "old": old_entries, "servers": server_checks}[MODE]()
    absent = not any(os.path.lexists(p) for p in ("/var/log/auth.log", "/var/log/secure"))
    check(f"{ROW}-no-log-file", absent, "/var/log/auth.log and /var/log/secure were absent the whole time")


run_row(ROW, main)
