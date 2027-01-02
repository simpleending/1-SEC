"""Reads new mail from a mailbox on a real Dovecot server, over TLS, and moves
surely forged mail to a folder when the settings allow it.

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
import re
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from email.message import EmailMessage

from lib import BIN, Engine, check, free_port, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true" or getpass.getuser() != "runner":
    sys.exit("This test starts a mail server. It runs only on a throwaway GitHub machine.")

ROW = "MAILBOX"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mailbox-"))
USER, PASSWORD, SERVER = "archive@harborline.test", 'horse "battery" \\ staple', "mx.harborline.test"
SECRET = "zebra7481"  # stands in every subject and text, and nowhere else
CERT, KEY = str(WORK / "cert.pem"), str(WORK / "key.pem")
PORT = free_port()
CONFIG = WORK / "dovecot.conf"
ASIDE = "1-SEC suspicious"


def start_dovecot(offers=""):
    """offers is what the server says that it can do; empty for everything it can."""
    WORK.chmod(0o755)
    (WORK / "offers").write_text(f"imap_capability = {offers}\n" if offers else "")
    if CONFIG.exists():
        log = open(WORK / "start.log", "ab")
        return subprocess.Popen(["sudo", "dovecot", "-F", "-c", str(CONFIG)], stdout=log, stderr=log)
    sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", KEY, "-out", CERT, "-days", "2", "-subj", "/CN=localhost",
       "-addext", "subjectAltName=DNS:localhost")
    (WORK / "users").write_text(f"{USER}:{{PLAIN}}{PASSWORD}::::::\n")
    me, group = getpass.getuser(), grp.getgrgid(os.getgid()).gr_name
    CONFIG.write_text(f"""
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
!include {WORK}/offers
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
    return start_dovecot(offers)


def client():
    box = imaplib.IMAP4_SSL("localhost", PORT, ssl_context=ssl.create_default_context(cafile=CERT))
    box.login(USER, PASSWORD)  # imaplib puts the quotation marks around it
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


def held(folder):
    """Every message of a folder: its bytes, and whether somebody read it."""
    box = client()
    answer, _ = box.select(f'"{folder}"', readonly=True)
    out = {}
    if answer == "OK" and box.search(None, "ALL")[1][0]:
        for part in box.fetch("1:*", "(FLAGS BODY.PEEK[])")[1]:
            if isinstance(part, tuple):
                out[part[1].replace(b"\r\n", b"\n")] = b"\\Seen" in part[0]
    box.logout()
    return out


def break_after(command):
    """A door in front of Dovecot that breaks the first connection as soon as the
    server answered this command. The engine never sees the answer."""
    near_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    near_side.load_cert_chain(CERT, KEY)
    door, broken = socket.create_server(("127.0.0.1", 0)), []

    def pass_on(raw):
        try:
            with near_side.wrap_socket(raw, server_side=True) as near, ssl.create_default_context(cafile=CERT).wrap_socket(
                    socket.create_connection(("127.0.0.1", PORT)), server_hostname="localhost") as far:
                sent = False
                while True:
                    for side in select.select([near, far], [], [])[0]:
                        data = side.recv(65536)
                        while side.pending():
                            data += side.recv(65536)
                        if not data:
                            return
                        if side is far and sent:
                            broken.append(data)
                            return
                        sent = sent or side is near and command in data and not broken
                        (far if side is near else near).sendall(data)
        except OSError as e:
            print("a connection through the door ended:", e, flush=True)

    def serve():
        while True:
            threading.Thread(target=pass_on, args=(door.accept()[0],), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return door.getsockname()[1], broken


def moving(server):
    """Surely forged mail leaves the mailbox, nothing else does."""
    box = client()
    box.create("Staff")
    strict = lambda who, name: mail(f"{who} <{who.split()[0].lower()}@harborline.test>", name, result="fail (p=reject dis=none)")
    program = lambda name: mail("Li Wei <li@stranger.test>", name, "invoice.pdf.exe")
    honest = [mail("Li Wei <li@partner.test>", f"good-{i}") for i in range(4)] + [
        mail("Tom Reed <tom@harborline.test>", "own"), mail("Eva Lind <eva@harborline.test>", "weak-rule", result="fail"),
        mail("News <news@partner.test>", "with-archive", "price-list.pdf")]
    plain = lambda *list: {m.replace(b"\r\n", b"\n"): False for m in list}
    rule = {"deepfake_shield": {"enabled": True, "min_severity": "HIGH", "actions": [{"action": "move_mail", "min_severity": "HIGH"}]}}

    def engine(name, dry=False, port=PORT):
        folder = WORK / name
        folder.mkdir()
        return Engine({"deepfake_shield": {"mail": {"servers": [SERVER], "own_domains": ["harborline.test"]}}}, {
            "enforcement": {"enabled": True, "dry_run": dry, "policies": rule},
            "collectors": {"enabled": True, "state_dir": str(folder / "state"), "sources": [
                {"type": "imap", "move": True, "log_path": f"imaps://{USER.replace('@', '%40')}@localhost:{port}/Staff"}]}}, folder=str(folder))

    def done(e):
        return [r for r in e.get("/api/v1/enforce/history?limit=1000").get("records") or [] if r["action"] == "move_mail"]

    def undo_in(e, name):
        return sh(BIN, "enforce", "undo", name, "--config", e.path, check_exit=False, env=e.env(), cwd=e.folder)

    def ready(e):
        if not wait(lambda: list((pathlib.Path(e.folder) / "state").glob("imap-*.json")), 60):
            raise RuntimeError("the engine did not open the mailbox: " + e.tail())
        time.sleep(3)

    with engine("dry", dry=True) as e:
        ready(e)
        first = [strict("Tom Reed", "dry-1"), program("dry-2")]
        put(box, "Staff", *first)
        wait(lambda: len(done(e)) >= 2, 100, 1)
        check(ROW, [r["status"] for r in done(e)] == ["DRY_RUN"] * 2 and held("Staff") == plain(*first) and not held(ASIDE),
              f"dry_run only says what it would move: {done(e)}")

    with engine("move") as e:
        ready(e)
        bad = [strict("Ann Hill", "bad-1"), program("bad-2"), strict("Bob Stone", "bad-3")]
        put(box, "Staff", honest[0], bad[0], *honest[1:4], bad[1], *honest[4:], bad[2])
        check(ROW, wait(lambda: len(held(ASIDE)) == 3, 100, 1) and held(ASIDE) == plain(*bad),
              f"three forged mails are in the folder {ASIDE!r}, complete and unread: {len(held(ASIDE))}, {done(e)}")
        time.sleep(65)
        check(ROW, held("Staff") == plain(*first, *honest), f"the {len(honest)} other mails and the 2 old ones stayed, byte for byte and unread: {len(held('Staff'))}")
        names = [re.search(r"mail-[0-9a-f]{10}", r["details"])[0] for r in done(e) if r["status"] == "SUCCESS"]
        check(ROW, len(set(names)) == 3, f"each move has a name: {names}")

        undo = lambda name: undo_in(e, name)
        tries = len(done(e))
        for name in sorted(set(names)):
            answer = undo(name)
            if answer.returncode:
                print(answer.stdout + answer.stderr, flush=True)
        check(ROW, held("Staff") == plain(*first, *honest, *bad) and not held(ASIDE), "1sec enforce undo put all three back, complete and unread")
        again, strange = undo(names[0]), undo("mail-0123456789")
        check(ROW, again.returncode != 0 and "already put back" in again.stdout + again.stderr and strange.returncode != 0, f"a second undo and a wrong name say so: {(again.stdout + again.stderr)[-200:]}")
        time.sleep(130)
        check(ROW, held("Staff") == plain(*first, *honest, *bad) and len(done(e)) == tries, "a mail that came back is not moved again")
        told = json.dumps(e.get("/api/v1/alerts?limit=10000")) + json.dumps(done(e)) + e.tail(100000)
        check(ROW, SECRET not in told and "battery" not in told, "alerts, history and log show no subject, no text and no password")
    box.logout()

    def restart(server, offers):
        sh("sudo", "kill", str(server.pid))
        server.wait(20)
        server = start_dovecot(offers)
        if not wait(reachable, 30, 0.5):
            raise RuntimeError("Dovecot does not come back: " + (WORK / "start.log").read_text()[-800:])
        box = client()
        said = box.capability()[1][0].decode().split()
        check(ROW, ("MOVE" in said) == (not offers) and ("UIDPLUS" in said) == (not offers or "UIDPLUS" in offers), f"Dovecot offers {said}")
        return server, box

    before = held("Staff")
    server, box = restart(server, "IMAP4rev1 UIDPLUS LITERAL+")
    with engine("copy") as e:
        ready(e)
        late, fine = strict("Ida Holm", "late"), mail("Li Wei <li@partner.test>", "late-good")
        box.select("Staff")
        box.store("1", "+FLAGS", "(\\Deleted)")  # somebody else's mark must not take effect
        put(box, "Staff", late, fine)
        check(ROW, wait(lambda: held(ASIDE) == plain(late), 100, 1), f"a server without MOVE: copied, checked and taken out: {done(e)}")
        check(ROW, wait(lambda: held("Staff") == {**before, **plain(fine)}, 20, 1), f"nothing else left the mailbox, not even a mail that somebody marked for deletion: {len(held('Staff'))}")
        box.store("1", "-FLAGS", "(\\Deleted)")
    box.logout()
    before = held("Staff")
    server, box = restart(server, "IMAP4rev1 LITERAL+")
    with engine("neither") as e:
        ready(e)
        last = strict("Max Berg", "last")
        put(box, "Staff", last)
        tried = wait(lambda: done(e), 100, 1)
        check(ROW, tried and tried[0]["status"] == "FAILED" and held("Staff") == {**before, **plain(last)}, f"a server with neither: the mail stays and the history says why: {tried}")
    box.logout()
    before, aside = held("Staff"), held(ASIDE)
    server, box = restart(server, "")
    port, broken = break_after(b"UID MOVE")
    with engine("broken", port=port) as e:
        ready(e)
        lost = strict("Kim Dale", "lost")
        put(box, "Staff", lost)
        tried = wait(lambda: done(e), 100, 1)
        said = json.dumps(tried)
        check(ROW, broken and tried and tried[0]["status"] == "FAILED" and "not known whether the mail moved" in said,
              f"the connection broke after the move: the history does not say that nothing happened: {tried}")
        check(ROW, held("Staff") == before and held(ASIDE) == {**aside, **plain(lost)}, "Dovecot did move the mail")
        name = re.search(r"mail-[0-9a-f]{10}", said)
        answer = undo_in(e, name[0] if name else "mail-0000000000")
        check(ROW, answer.returncode == 0 and held("Staff") == {**before, **plain(lost)} and held(ASIDE) == aside,
              f"the undo found it and put it back: {(answer.stdout + answer.stderr)[-200:]}")
    box.logout()
    return server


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

        server = moving(server)
        box = client()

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
