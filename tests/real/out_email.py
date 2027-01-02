"""OUT-EMAIL: alerts by email through a real Postfix with Dovecot sign-in.

STARTTLS on port 587 and TLS on connect on port 465, both with a private CA.
Every address is a local mailbox of this computer, and Postfix is told to send
nothing anywhere else. For the daily report the clock of this computer is put
forward. Needs root, postfix, dovecot-core, openssl, ONESEC_BIN.
"""
import email
import email.policy
import hashlib
import mailbox
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
import uuid

from lib import BIN, check, run_row, sh, wait
from out_common import BAD_BYTES, HOSTILE_PATH, Source, make_ca, read_lines

ROW = "OUT-EMAIL"
WORK = "/etc/onesec-mail"
DOMAIN = "onesec.test"
USER = "alerts@" + DOMAIN
PASSWORD = secrets.token_urlsafe(24)
WRONG = secrets.token_urlsafe(24)
BOXES = ("ops", "night", "tlsbox", "evil", "never")
HOSTILE_HOST = "srv\r\nBcc: evil@onesec.test\r\nX-Forged: 1\r\n\r\n.\r\nRCPT TO:<evil@onesec.test>"


def setup(cert, key):
    for user in BOXES:
        sh("useradd", "-M", user)
    for setting in (f"myhostname=mail.{DOMAIN}", f"mydestination={DOMAIN}, localhost", "inet_interfaces=loopback-only",
                    "inet_protocols=ipv4", "relayhost=", "default_transport=error:no mail leaves this computer",
                    "relay_transport=error:no mail leaves this computer", "maillog_file=/var/log/postfix.log",
                    f"smtpd_tls_cert_file={cert}", f"smtpd_tls_key_file={key}", "smtpd_tls_security_level=may",
                    "smtpd_tls_auth_only=yes", "smtpd_sasl_type=dovecot", "smtpd_sasl_path=private/auth",
                    "smtpd_sasl_auth_enable=yes", "smtpd_relay_restrictions=permit_sasl_authenticated,reject",
                    "smtpd_recipient_restrictions=permit_sasl_authenticated,reject"):
        sh("postconf", "-e", setting)
    for port, options in (("587", []), ("465", ["smtpd_tls_wrappermode=yes"]), ("2526", ["smtpd_tls_security_level=none"])):
        sh("postconf", "-M", f"{port}/inet={port} inet n - n - - smtpd")
        for option in options:
            sh("postconf", "-P", f"{port}/inet/{option}")
    with open("/etc/dovecot/test-users", "w") as f:
        f.write(f"{USER}:{{PLAIN}}{PASSWORD}\n")
    with open("/etc/dovecot/dovecot.conf", "w") as f:
        f.write("""protocols =
ssl = no
auth_mechanisms = plain login
passdb {
  driver = passwd-file
  args = scheme=PLAIN username_format=%u /etc/dovecot/test-users
}
userdb {
  driver = static
  args = uid=nobody gid=nogroup home=/nonexistent
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
""")
    sh("systemctl", "restart", "dovecot")
    sh("systemctl", "restart", "postfix")
    for port in (587, 465, 2526):
        if not wait(lambda: listens(port), 30):
            raise RuntimeError(f"Postfix does not listen on {port}: " + "\n".join(read_lines("/var/log/postfix.log")[-20:]))


def listens(port):
    try:
        socket.create_connection(("127.0.0.1", port), 2).close()
        return True
    except OSError:
        return False


def messages(user):
    path = f"/var/mail/{user}"
    if not os.path.exists(path):
        return []
    return [email.message_from_bytes(m.as_bytes(), policy=email.policy.default) for m in mailbox.mbox(path)]


def empty(*users):
    for user in users or BOXES:
        if os.path.exists(f"/var/mail/{user}"):
            os.unlink(f"/var/mail/{user}")


def ids(message):
    return re.findall(r"Alert ID: (\S+)", message.get_content())


def got(user, count, timeout):
    wait(lambda: len(messages(user)) >= count, timeout, 0.5)
    return messages(user)


def output(name, port, to, ca, **extra):
    row = {"name": name, "type": "email", "address": f"localhost:{port}", "from": f"1-SEC <{USER}>",
           "to": [f"{user}@{DOMAIN}" for user in to], "username": USER, "password_env": "SMTP_PASSWORD",
           "ca_file": ca, "group_minutes": 1}
    row.update(extra)
    return row


def engine_with(name, outputs, password=PASSWORD):
    os.environ["SMTP_PASSWORD"] = password
    folder = tempfile.mkdtemp(prefix=f"mail-{name}-")
    return Source(folder, outputs)


def grouping(ca, other_ca):
    empty()
    engine = engine_with("grouping", [
        output("mail", 587, ("ops", "night"), ca),
        output("mail-tls", 465, ("tlsbox",), ca, protocol="tls"),
        output("no-starttls", 2526, ("never",), ca),
        output("wrong-ca", 587, ("never",), other_ca)])
    with engine:
        quiet = engine.raise_alerts(1, "medium") + engine.raise_alerts(1, "low")
        started = time.monotonic()
        first = engine.raise_alerts(1, "high")[0]
        boxes = {user: got(user, 1, 20) for user in ("ops", "night", "tlsbox")}
        took = time.monotonic() - started
        check(f"{ROW}-first-at-once", all(len(m) == 1 and ids(m[0]) == [first["id"]] for m in boxes.values()),
              f"one message with the alert in ops, night (STARTTLS) and tlsbox (TLS on connect): "
              f"{[len(m) for m in boxes.values()]} after {took:.1f}s")
        later = [a["id"] for a in engine.raise_alerts(3, "high")]
        time.sleep(8)
        held = len(messages("ops"))
        serious = engine.raise_alerts(1, "critical")[0]
        mails = got("ops", 2, 15)
        check(f"{ROW}-serious-not-held", held == 1 and len(mails) == 2 and ids(mails[1]) == [serious["id"]],
              f"3 high alerts sent nothing for 8s ({held} message), then a critical one arrived alone: {len(mails)} messages")
        mails = got("ops", 3, 90)
        group = mails[2] if len(mails) > 2 else None
        waited = time.monotonic() - started
        check(f"{ROW}-grouped", group is not None and sorted(ids(group)) == sorted(later) and "3 alerts" in group["Subject"] and waited > 50,
              f"after {waited:.0f}s message 3 has subject {group and str(group['Subject'])!r} and {group and len(ids(group))} alerts")
        sent_ids = [i for m in messages("ops") for i in ids(m)]
        check(f"{ROW}-below-min-severity", not set(sent_ids) & {a["id"] for a in quiet} and len(sent_ids) == len(set(sent_ids)) == 5,
              f"{len(sent_ids)} alert entries mailed, none twice, the medium and low alert in none")
        # The group message went out; the next alert is not more serious than it.
        following = engine.raise_alerts(1, "high")[0]
        time.sleep(10)
        check(f"{ROW}-after-group-waits", len(messages("ops")) == 3,
              f"a high alert just after the grouped message of high alerts: {len(messages('ops')) - 3} message(s) within 10s, "
              f"documented is that it is collected (alert {following['id'][:8]})")
        stats = engine.outputs()
        for name, word in (("no-starttls", "STARTTLS"), ("wrong-ca", "certificate")):
            s = stats[name]
            check(f"{ROW}-{name}", not messages("never") and s["sent"] == 0 and word in s["last_error"],
                  f"{len(messages('never'))} messages, sent {s['sent']}, error {s['last_error'][:160]!r}")


def hostile(ca):
    empty()
    engine = engine_with("hostile", [output("mail", 587, ("ops",), ca)])
    with engine:
        engine.post(f"/srv/data/mark-hostile/{uuid.uuid4().hex}")
        got("ops", 1, 20)
        engine.post(HOSTILE_PATH + uuid.uuid4().hex, hash=hashlib.sha256(BAD_BYTES).hexdigest(), host_id=HOSTILE_HOST)
        mails = got("ops", 2, 20)
        time.sleep(3)
        mails = messages("ops")
        alerts = engine.alerts()
    headers = [sorted({k.lower() for k in m.keys()}) for m in mails]
    forged = [k for h in headers for k in h if k in ("bcc", "cc", "x-forged")]
    one = all(len(m.get_all("Subject")) == 1 and len(m.get_all("To")) == 1 and m["To"] == f"ops@{DOMAIN}" for m in mails)
    complete = all("To see an alert in full" in m.get_content() for m in mails)
    log = "\n".join(read_lines("/var/log/postfix.log"))
    check(f"{ROW}-hostile-input", any("\r\n" in str(a["metadata"].get("host_id", "")) for a in alerts)
          and any("\n" in a["description"] for a in alerts),
          f"the engine holds an alert with line breaks in its computer name and description ({len(alerts)} alerts)")
    check(f"{ROW}-hostile", len(mails) == 2 and not forged and one and complete and not messages("evil")
          and "to=<evil@" not in log,
          f"{len(mails)} messages, forged headers {forged}, one To and Subject each {one}, bodies complete {complete}, "
          f"{len(messages('evil'))} in the other mailbox; subjects {[str(m['Subject'])[:90] for m in mails]}")


def password(ca):
    empty()
    engine = engine_with("password", [output("mail", 587, ("ops",), ca)], WRONG)
    with engine:
        alert = engine.raise_alerts(1, "critical")[0]
        time.sleep(20)
        def cli(*more):
            return subprocess.run([BIN, "enforce", "webhooks", "stats", "--config", engine.path, *more],
                                  capture_output=True, text=True, env=engine.env(), cwd=engine.folder, timeout=30)

        s = engine.outputs()["mail"]
        check(f"{ROW}-wrong-password", not messages("ops") and s["sent"] == 0 and s["failed"] == 0 and s["waiting"] >= 1
              and "refused the user name or password" in cli("--format", "json").stdout,
              f"{len(messages('ops'))} messages, waiting {s['waiting']}, failed {s['failed']}; `1sec enforce webhooks stats "
              f"--format json` gives the error {s['last_error']!r}")
        table = cli()
        lines = [line.strip() for line in table.stdout.splitlines() if line.strip().startswith("mail:")]
        check(f"{ROW}-wrong-password-table", "password" in table.stdout,
              f"`1sec enforce webhooks stats` without flags (exit {table.returncode}) shows the reason: "
              f"{'password' in table.stdout}; its line is {lines}")
    os.environ["SMTP_PASSWORD"] = PASSWORD
    with engine:
        mails = got("ops", 1, 220)
        time.sleep(3)
        mails = messages("ops")
        check(f"{ROW}-password-corrected", len(mails) == 1 and ids(mails[0]) == [alert["id"]],
              f"after a restart with the right password: {len(mails)} message with the waiting alert")
    leaked = []
    for directory, _, names in os.walk(engine.folder):
        for name in names:
            with open(os.path.join(directory, name), "rb") as f:
                data = f.read()
            if PASSWORD.encode() in data or WRONG.encode() in data:
                leaked.append(name)
    check(f"{ROW}-password-not-stored", not leaked, f"files in the engine's folder holding a password: {leaked}")


def offline(ca):
    empty()
    engine = engine_with("offline", [output("mail", 587, ("ops",), ca)])
    with engine:
        sh("systemctl", "stop", "postfix")
        alert = engine.raise_alerts(1, "critical")[0]
        time.sleep(8)
        s = engine.outputs()["mail"]
        check(f"{ROW}-server-down", not listens(587) and not messages("ops") and s["sent"] == 0 and s["waiting"] >= 1,
              f"Postfix stopped: waiting {s['waiting']}, error {s['last_error'][:120]!r}")
        sh("systemctl", "start", "postfix")
        mails = got("ops", 1, 220)
        time.sleep(3)
        check(f"{ROW}-server-back", [ids(m) for m in messages("ops")] == [[alert["id"]]],
              f"Postfix started: {len(messages('ops'))} message with the waiting alert")
        empty()
        sh("systemctl", "stop", "postfix")
        alert = engine.raise_alerts(1, "high")[0]
        time.sleep(3)
    sh("systemctl", "start", "postfix")
    with engine:
        got("ops", 1, 220)
        time.sleep(3)
        check(f"{ROW}-engine-restart", [ids(m) for m in messages("ops")] == [[alert["id"]]],
              f"Postfix down and the engine restarted: {len(messages('ops'))} message with the waiting alert")


def report(ca):
    """Runs last: Dovecot does not like a clock that goes back."""
    empty()
    hour = (time.localtime().tm_hour + 2) % 24
    engine = engine_with("report", [output("mail", 587, ("ops",), ca, min_severity="critical", report="daily", report_hour=hour)])
    with engine:
        engine.raise_alerts(3, "high")
        engine.raise_alerts(2, "medium")
        time.sleep(65)  # the engine looks once a minute
        early = len(messages("ops"))
        now = time.localtime()
        ahead = 7200 - (now.tm_min * 60 + now.tm_sec) + 60
        sh("timedatectl", "set-ntp", "false")
        sh("date", "-s", f"@{int(time.time()) + ahead}")
        try:
            got("ops", 1, 150)
            time.sleep(65)
            mails = messages("ops")
            text = mails[0].get_content() if mails else ""
            counted = {level: int(n) for level, n in re.findall(r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO) +(\d+)", text, re.M)}
            stored = {}
            for a in engine.alerts():
                stored[a["severity"]] = stored.get(a["severity"], 0) + 1
            check(f"{ROW}-report", early == 0 and len(mails) == 1 and "Report of" in mails[0]["Subject"] and counted == stored and "Marked file high: 3 times" in text and "Marked file medium: 2 times" in text,
                  f"before {hour}:00 {early} messages, after it {len(mails)}; subject {mails[0]['Subject'] if mails else None!r}; counts {counted}, in the engine {stored}")
        finally:
            sh("date", "-s", f"@{int(time.time()) - ahead}")


def main():
    os.makedirs(WORK, exist_ok=True)
    ca, cert, key = make_ca(WORK)
    other_ca, _, _ = make_ca(WORK, tag="other-")
    print(f"server: Postfix {sh('postconf', '-h', 'mail_version').stdout.strip()}, Dovecot {sh('dovecot', '--version').stdout.strip()}", flush=True)
    setup(cert, key)
    try:
        for part in (grouping, hostile, password, offline, report):
            try:
                part(*((ca, other_ca) if part is grouping else (ca,)))
            except Exception as error:  # one part must not hide the others
                check(f"{ROW}-{part.__name__}", False, f"did not finish: {type(error).__name__}: {str(error)[:600]}")
    finally:
        print("--- postfix ---\n" + "\n".join(read_lines("/var/log/postfix.log")[-60:]), flush=True)


run_row(ROW, main)
