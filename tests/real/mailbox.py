"""Reads new mail from a mailbox on a real Dovecot server, over TLS.

Python's own IMAP client puts the messages into the mailbox and looks at it
afterwards. All names end in .test, and nothing leaves the machine.

For a throwaway Ubuntu machine only. Needs: dovecot-imapd, openssl, sudo, ONESEC_BIN.
"""
import getpass
import grp
import imaplib
import io
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile
from email.message import EmailMessage

from lib import Engine, check, free_port, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true" or getpass.getuser() != "runner":
    sys.exit("This test starts a mail server. It runs only on a throwaway GitHub machine.")

ROW = "MAILBOX"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mailbox-"))
USER, PASSWORD, SERVER = "archive@harborline.test", 'horse "battery" \\ staple', "mx.harborline.test"
SECRET = "zebra7481"  # stands in every subject and text, and nowhere else
CERT, KEY = str(WORK / "cert.pem"), str(WORK / "key.pem")
PORT = free_port()


def start_dovecot():
    WORK.chmod(0o755)
    sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", KEY, "-out", CERT, "-days", "2", "-subj", "/CN=localhost",
       "-addext", "subjectAltName=DNS:localhost")
    (WORK / "users").write_text(f"{USER}:{{PLAIN}}{PASSWORD}::::::\n")
    me, group = getpass.getuser(), grp.getgrgid(os.getgid()).gr_name
    (WORK / "dovecot.conf").write_text(f"""
protocols = imap
base_dir = {WORK}/run
log_path = {WORK}/dovecot.log
first_valid_uid = 500
ssl = required
ssl_cert = <{CERT}
ssl_key = <{KEY}
disable_plaintext_auth = yes
mail_location = maildir:{WORK}/box
passdb {{
  driver = passwd-file
  args = scheme=PLAIN {WORK}/users
}}
userdb {{
  driver = static
  args = uid={me} gid={group} home={WORK}/home
}}
namespace inbox {{
  inbox = yes
  separator = /
}}
service imap-login {{
  inet_listener imap {{
    port = 0
  }}
  inet_listener imaps {{
    address = 127.0.0.1
    port = {PORT}
    ssl = yes
  }}
}}
""")
    log = open(WORK / "start.log", "ab")
    return subprocess.Popen(["sudo", "dovecot", "-F", "-c", str(WORK / "dovecot.conf")], stdout=log, stderr=log)


def client():
    box = imaplib.IMAP4_SSL("localhost", PORT, ssl_context=ssl.create_default_context(cafile=CERT))
    box.login(USER, '"' + PASSWORD.replace("\\", "\\\\").replace('"', '\\"') + '"')
    return box


def reachable():
    try:
        client().logout()
        return True
    except (OSError, imaplib.IMAP4.error):
        return False


def mail(sender, name, attachment=None, result="pass"):
    m = EmailMessage()
    m["Authentication-Results"] = f"{SERVER}; dmarc={result} header.from={sender.split('@')[1].strip('>')}"
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, USER, f"{SECRET} {name}", f"<{name}@harborline.test>"
    m.set_content(f"{SECRET} See you at ten. Ünal")
    if attachment:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as z:
            z.writestr(attachment, "no program")
        m.add_attachment(packed.getvalue(), maintype="application", subtype="zip", filename="file.zip")
    return m.as_bytes()


def put(box, folder, *messages):
    for raw in messages:
        answer, text = box.append(folder, None, None, raw)
        if answer != "OK":
            raise RuntimeError(f"Dovecot did not take the message: {text}")


def body():
    server = start_dovecot()
    try:
        if not wait(reachable, 30, 0.5):
            raise RuntimeError("Dovecot does not answer: " + (WORK / "start.log").read_text()[-800:] + sh("sudo", "tail", "-n", "20", str(WORK / "dovecot.log"), check_exit=False).stdout)
        box = client()
        box.create("Archive")
        disguised = mail("Li Wei <li@stranger.test>", "old", "invoice.pdf.exe")
        put(box, "Archive", disguised)

        os.environ.update(IMAP_PASSWORD=PASSWORD, SSL_CERT_FILE=CERT)
        folder = WORK / "engine"
        folder.mkdir()
        engine = Engine({"deepfake_shield": {"mail": {"servers": [SERVER], "own_domains": ["harborline.test"]}}}, {
            "collectors": {"enabled": True, "state_dir": str(WORK / "state"), "sources": [
                {"type": "imap", "log_path": f"imaps://{USER.replace('@', '%40')}@localhost:{PORT}/Archive"}]}}, folder=str(folder))

        def kinds():
            return sorted(a["type"] for a in engine.alerts("deepfake_shield") if a["severity"] != "INFO")

        def source():
            return json.dumps(engine.get("/api/v1/status"))

        with engine:
            started = wait(lambda: list((WORK / "state").glob("imap-*.json")), 60)
            check(ROW, started, "the engine signed in to Dovecot over TLS and saved its place")
            time.sleep(5)
            check(ROW, not kinds(), f"mail from before the start is not read: {kinds()}")
            put(box, "Archive", mail("Li Wei <li@partner.test>", "honest"), mail("Tom Reed <tom@harborline.test>", "forged", result="fail"),
                mail("Li Wei <li@stranger.test>", "program", "invoice.pdf.exe"))
            want = ["disguised_attachment", "own_domain_forged"]
            check(ROW, wait(lambda: kinds() == want, 100, 1), f"new mail was read within a minute or so and raised {kinds()}, wanted {want}")
            time.sleep(65)
            check(ROW, kinds() == want, f"the next look reads nothing twice: {kinds()}")
            told = json.dumps(engine.get("/api/v1/alerts?limit=10000")) + source()
            check(ROW, SECRET not in told and "battery" not in told, "alerts and status show no subject, no text and no password")
        put(box, "Archive", mail("Ann Hill <ann@harborline.test>", "while-off", result="fail"))
        with engine:
            want = sorted(want + ["own_domain_forged"])
            check(ROW, wait(lambda: len(kinds()) >= 1 and "own_domain_forged" in kinds(), 100, 1), f"after a restart it read the mail that came in the meantime: {kinds()}")
            time.sleep(3)
            fresh = [a for a in engine.alerts("deepfake_shield") if "ann@harborline.test" in json.dumps(a)]
            again = [a for a in engine.alerts("deepfake_shield") if a["type"] == "disguised_attachment"]
            check(ROW, len(fresh) == 1 and len(again) <= 1, f"{len(fresh)} alert about the new message, {len(again)} about the old one")
        answer, seen = box.status("Archive", "(MESSAGES UNSEEN)")
        check(ROW, b"MESSAGES 5" in seen[0] and b"UNSEEN 5" in seen[0], f"every message is still there and unread: {seen[0].decode()}")

        os.environ["SSL_CERT_FILE"] = "/dev/null"
        before = sh("sudo", "cat", str(WORK / "dovecot.log")).stdout.count("imap-login: Login:")
        with engine:
            refused = wait(lambda: "certificate" in engine.tail(20000), 60, 1)
            after = sh("sudo", "cat", str(WORK / "dovecot.log")).stdout.count("imap-login: Login:")
            check(ROW, refused and before == after, "a server with a certificate of an unknown authority gets no password, and the log says why")
        logs = pathlib.Path(engine.log).read_text(errors="replace")
        check(ROW, SECRET not in logs and "battery" not in logs, "the log shows no subject, no text and no password")
        box.logout()
    finally:
        sh("sudo", "kill", str(server.pid), check_exit=False)
        if sys.exc_info()[0]:
            print(sh("sudo", "tail", "-n", "30", str(WORK / "dovecot.log"), check_exit=False).stdout)


run_row(ROW, body)
