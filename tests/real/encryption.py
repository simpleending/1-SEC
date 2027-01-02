"""Encryption of documents: what stays quiet, what is told, who did it, and what a stop saves.

The encrypting program is scramble() below. It changes only files that this test
made in a new temporary folder. Still, it runs only on a throwaway GitHub
machine. Anywhere else use --quiet-only, which does ordinary work and checks
that no alert comes.

Needs: git, ONESEC_BIN. Linux as root, for the program name and the network share.
"""
import datetime
import gzip
import json
import os
import platform
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

from lib import Engine, check, free_port, run_row, sh, wait

ROW = "encryption"
SYSTEM = platform.system()
NAMED = SYSTEM in ("Linux", "Windows")
FILES = 400
MODULE = "ransomware"
WORDS = b"The meeting moved to Tuesday. Please bring the report with you.\r\n"


def scramble(folder, mark):
    """Overwrite every file below folder with random data. Never leaves this test's folder."""
    folder = os.path.realpath(folder)
    if not os.path.exists(os.path.join(os.path.dirname(folder), mark)) or not os.path.basename(os.path.dirname(folder)).startswith("encryption-"):
        sys.exit("this is not the folder of the test")
    for base, _, names in os.walk(folder):
        for name in sorted(names):
            path = os.path.join(base, name)
            with open(path, "r+b") as f:
                for _ in range(3):
                    f.write(os.urandom(4096))
                    f.flush()
                    time.sleep(0.004)
            for attempt in range(20):
                try:
                    os.replace(path, path + ".k7x2q")
                    break
                except PermissionError:  # on Windows another program may look at the file just now
                    if attempt == 19:
                        raise
                    time.sleep(0.05)


def document(name):
    """Real small files of each kind, so that their start says what they are."""
    kind = name.rsplit(".", 1)[1]
    if kind == "txt":
        return WORDS * 60
    if kind == "pdf":
        return b"%PDF-1.7\n" + os.urandom(9000)
    if kind == "jpg":
        return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + os.urandom(9000)
    path = os.path.join(tempfile.gettempdir(), f"part-{os.getpid()}.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", WORDS * 40)
        z.writestr("word/media/image1.png", os.urandom(6000))
    with open(path, "rb") as f:
        data = f.read()
    os.remove(path)
    return data


def make_documents(folder, files=FILES):
    """Files that are two days old. Younger ones belong to the job that made them."""
    past = time.time() - 48 * 3600
    for n in range(files):
        name = f"{n:04}." + ("docx", "pdf", "txt", "jpg", "xlsx")[n % 5]
        path = os.path.join(folder, f"team{n % 4}", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(document(name))
        os.utime(path, (past, past))


class Room:
    """One temporary folder with documents, decoys and an engine that watches them."""

    def __init__(self, stop=False, dry_run=True, files=FILES, away=False):
        self.away = away
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="encryption-"))
        self.mark = f"mark-{os.getpid()}"
        open(os.path.join(self.root, self.mark), "w").close()
        self.docs, self.decoys = os.path.join(self.root, "documents"), os.path.join(self.root, "decoys")
        os.mkdir(self.decoys)
        make_documents(self.docs, files)
        if away:
            for folder in (self.docs, self.decoys):
                os.rename(folder, folder + ".away")
        rule = {"enabled": True, "min_severity": "HIGH", "max_actions_per_min": 5, "actions": [{"action": "kill_process", "min_severity": "CRITICAL"}]}
        self.engine = Engine({MODULE: {
            "encryption_threshold": 10, "watch_documents": [self.docs], "canary_dirs": [self.decoys],
            "canary_state_file": os.path.join(self.root, "canaries.json"), "stop_program": stop,
        }}, extra={"enforcement": {"enabled": True, "dry_run": dry_run, "policies": {MODULE: rule}}})

    def __enter__(self):
        self.engine.start()
        return self if self.away else self.learned()

    def learned(self):
        learned = wait(lambda: (lambda d: d if d["folders"][0]["state"] in ("live", "compared") else None)(self.status()), 120)
        if not learned:
            raise RuntimeError(f"the folder was not learned: {self.status()}")
        time.sleep(3)
        print(f"watch: {json.dumps(self.status())}", flush=True)
        return self

    def __exit__(self, *exc):
        if exc[0] is not None:
            print(self.engine.tail(), flush=True)
        self.engine.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def status(self):
        return self.engine.evidence(MODULE)["documents"]

    def alerts(self):
        return [a for a in self.engine.alerts(MODULE) if a["type"] != "watched_folder_away"]

    def attack(self, folder):
        """Start the scrambling program, wait for the first alert, then for its end."""
        began = time.monotonic()
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--scramble", folder, self.mark])
        alert = wait(self.alerts, 60, 0.05)
        seconds = time.monotonic() - began
        try:
            code = child.wait(120)
        finally:
            if child.poll() is None:
                child.kill()
        left = sum(not name.endswith(".k7x2q") for _, _, names in os.walk(folder) for name in names)
        return child.pid, (alert or [None])[0], seconds, code, left

    def records(self):
        body = self.engine.get(f"/api/v1/enforce/history?module={MODULE}&limit=50")
        return [r for r in body.get("records") or [] if r["action"] == "kill_process"]


def ordinary_work(docs):
    """Bursts that change many files for good reasons."""
    def read(path):
        with open(path, "rb") as f:
            return f.read()

    def write(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    team = [os.path.join(docs, "team0", n) for n in sorted(os.listdir(os.path.join(docs, "team0")))]
    yield "one zip of everything"
    with zipfile.ZipFile(os.path.join(docs, "all.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for path in team:
            z.write(path, os.path.basename(path))
    yield "gzip each old file"
    for path in team[:60]:
        with gzip.open(path + ".gz", "wb") as f:
            f.write(read(path))
        os.remove(path)
    yield "git commit and checkout"
    repo = os.path.join(docs, "repo")
    shutil.copytree(os.path.join(docs, "team1"), repo)
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "core.autocrlf=false", "-C", repo]
    sh(*git, "init", "-q", "-b", "one")
    sh(*git, "add", ".")
    sh(*git, "commit", "-qm", "one")
    sh(*git, "checkout", "-qb", "two")
    for name in sorted(os.listdir(repo))[:50]:
        if name != ".git":
            os.remove(os.path.join(repo, name))
    sh(*git, "commit", "-qam", "two")
    sh(*git, "checkout", "-q", "one")
    sh(*git, "gc", "-q")
    yield "photo import"
    for n in range(80):
        write(os.path.join(docs, "photos", f"IMG_{n:04}.jpg"), document("a.jpg"))
        write(os.path.join(docs, "photos", f"IMG_{n:04}.heic"), b"\x00\x00\x00\x18ftypheic" + os.urandom(20000))
    yield "package build"
    source = os.path.dirname(json.__file__)
    for n in range(8):
        shutil.copytree(source, os.path.join(docs, "build", f"json{n}"), ignore=shutil.ignore_patterns("__pycache__"))
    sh(sys.executable, "-m", "compileall", "-q", os.path.join(docs, "build"))
    shutil.rmtree(os.path.join(docs, "build"))
    yield "database dumps, compressed or encrypted for the backup"
    base = os.path.join(docs, "base.db")
    db = sqlite3.connect(base)
    db.execute("create table notes (id integer primary key, body text)")
    db.executemany("insert into notes (body) values (?)", [(WORDS.decode() + str(n),) for n in range(3000)])
    db.commit()
    dump = "\n".join(db.iterdump()).encode()
    db.close()
    for n in range(30):
        plain = os.path.join(docs, "dumps", f"{n}.sql")
        write(plain, dump)
        write(plain + ".gz", gzip.compress(dump)) if n % 2 else write(plain + ".enc", b"Salted__" + os.urandom(20000))
        os.remove(plain)
    yield "backup into one archive and into encrypted pieces"
    with tarfile.open(os.path.join(docs, "backup.tar.gz"), "w:gz") as tar:
        tar.add(os.path.join(docs, "team2"), "team2")
    for _ in range(100):
        name = os.urandom(32).hex()
        write(os.path.join(docs, "pieces", name[:2], name), os.urandom(20000))
    yield "container of a disk encryption tool"
    write(os.path.join(docs, "safe.hc"), os.urandom(3_000_000))
    yield "video export"
    for n in range(40):
        write(os.path.join(docs, "film", f"part{n}.tmp"), os.urandom(50000))
    write(os.path.join(docs, "film", "film.mp4"), b"\x00\x00\x00\x20ftypisom" + os.urandom(2_000_000))
    for n in range(40):
        os.remove(os.path.join(docs, "film", f"part{n}.tmp"))
    yield "Office saves with a new file each time"
    for path in [os.path.join(docs, "team2", n) for n in sorted(os.listdir(os.path.join(docs, "team2")))][:60]:
        write(path + ".tmp", document(path))
        os.replace(path + ".tmp", path)
    yield "files moved to an archive folder"
    os.makedirs(os.path.join(docs, "archive"))
    for path in team[60:]:
        os.replace(path, os.path.join(docs, "archive", os.path.basename(path)))


def quiet():
    with Room() as room:
        for what in ordinary_work(room.docs):
            print(f"ordinary: {what}", flush=True)
            time.sleep(1)
        time.sleep(30 if SYSTEM == "Darwin" else 15)
        status, alerts = room.status(), room.alerts()
        check("ordinary work stays quiet", not alerts, [a["description"] for a in alerts] or f"no alert; {status['changes_checked']} changes checked")
        check("the watch saw the work", status["changes_checked"] > 300 and status["files_lost"] == 0, json.dumps(status))


def process(alert):
    return ((alert or {}).get("metadata") or {}).get("process_id")


def one_story(alerts):
    """One alert. On Windows the name can come later, with a second alert; the first then says why it is missing."""
    unnamed = [a for a in alerts if not process(a)]
    late = SYSTEM == "Windows" and len(alerts) == 2 and len(unnamed) == 1 and "did not catch a program" in unnamed[0]["description"]
    return len(alerts) == 1 or late


def told():
    """The stop is asked for, but dry_run stays on, so the program must finish."""
    with Room(stop=True) as room:
        pid, alert, seconds, code, left = room.attack(room.docs)
        time.sleep(8)
        alerts, records = room.alerts(), room.records()
        meta = (alert or {}).get("metadata") or {}
        print(f"alert after {seconds:.1f} s: {(alert or {}).get('description')}", flush=True)
        check("one attack gives one alert", one_story(alerts), [a["description"] for a in alerts])
        check("the alert is critical and names the folder", alert and alert["severity"] == "CRITICAL" and room.docs in alert["description"], alert and alert["severity"])
        check("number of files before the alert", 10 <= int(meta.get("files") or 0) < FILES, f"{meta.get('files')} of {FILES}")
        check("every lost file is counted", wait(lambda: room.status()["files_lost"] >= FILES * 0.98, 60), room.status()["files_lost"])
        if NAMED:
            check("the alert names the program", {process(a) for a in alerts if process(a)} == {str(pid)}, f"{[process(a) for a in alerts]}, started {pid}")
            check("dry run stops nothing", code == 0 and left == 0 and [r["status"] for r in records if r["target"] == str(pid)] == ["DRY_RUN"], f"exit {code}, {left} files left, {records}")
        else:
            check("the alert says that the program is unknown", "Program: unknown" in alert["description"] and "process_id" not in meta, meta)


def stopped():
    with Room(stop=True, dry_run=False, files=FILES * 2) as room:
        pid, _, _, code, left = room.attack(room.docs)
        check("the program was stopped", code != 0 and str(pid) in [process(a) for a in room.alerts()], f"exit {code}, started {pid}")
        check("files that the stop saved", left > FILES, f"{left} of {FILES * 2}; lost before the stop: {FILES * 2 - left}")
        check("the history says so", wait(lambda: [r["status"] for r in room.records() if r["target"] == str(pid)] == ["SUCCESS"], 10), room.records())


def absent():
    """Both folders are missing when the engine starts, as with a disk that is not connected yet."""
    with Room(away=True) as room:
        named = room.engine.validate()
        said = named.stdout + named.stderr
        check("the check of the settings names the folder and accepts it", named.returncode == 0 and said.count("is not watched: it is not there") == 2, f"exit {named.returncode}: {said[-500:]}")
        room.engine.send({"source": "trial", "type": "http_request", "severity": "INFO", "summary": "request", "source_ip": "203.0.113.9",
                          "details": {"path": "/item", "method": "GET", "body": "1' UNION SELECT username, password FROM users--"}})
        others = wait(lambda: room.engine.alerts("injection_shield"), 20)
        check("the other modules work meanwhile", others, [a["type"] for a in others or []])

        def told():
            return room.engine.alerts(MODULE, "watched_folder_away")
        first = wait(told, 60) or []
        time.sleep(10)
        check("one alert names both folders", len(told()) == 1 and first[0]["severity"] == "MEDIUM" and room.docs in first[0]["description"] and room.decoys in first[0]["description"], [a["description"] for a in told()])
        for folder in (room.docs, room.decoys):
            os.rename(folder + ".away", folder)
        room.learned()
        decoys = wait(lambda: (lambda c: c if c["Deployed"] == 2 and not c.get("Away") else None)(room.engine.evidence(MODULE)["canaries"]), 20)
        check("the decoys are made when the folder is there", decoys and len(os.listdir(room.decoys)) == 2, decoys)
        check("the return is no alert", not room.alerts() and len(told()) == 1, [a["description"] for a in room.alerts()])
        pid, alert, seconds, _, _ = room.attack(room.docs)
        check("encryption is found in the folder that came late", alert and alert["severity"] == "CRITICAL" and room.docs in alert["description"], f"after {seconds:.1f} s: {(alert or {}).get('description')}")
        if SYSTEM == "Linux":
            check("and the program is named", process(alert) == str(pid), f"{process(alert)}, started {pid}")


def decoys():
    with Room(stop=SYSTEM == "Linux", dry_run=False, files=20) as room:
        deadline = 15
        pid, alert, seconds, code, _ = room.attack(room.decoys)
        named = (alert or {}).get("metadata", {}).get("process_id") == str(pid)
        check("a decoy is told", alert and alert["type"] == "canary_triggered" and seconds < deadline, f"after {seconds:.1f} s: {(alert or {}).get('description')}")
        if SYSTEM == "Linux":
            check("the decoy names the program", named, (alert or {}).get("metadata"))
        time.sleep(6)
        alerts, changed = room.alerts(), room.engine.evidence(MODULE)["canaries"].get("Changed") or []
        check("one alert for both decoys", len(alerts) == 1, [a["description"] for a in alerts])
        check("no changed decoy is forgotten", len(changed) == 2 or code and len(changed) == 1, f"exit {code}, {changed}")


def notes():
    """The same readme in fifty folders is ordinary. The same demand in five is not."""
    with Room(files=20) as room:
        folders = [os.path.join(room.docs, f"project{n:02}") for n in range(50)]
        for folder in folders:
            os.mkdir(folder)
            with open(os.path.join(folder, "README.txt"), "w") as f:
                f.write("How to use this folder\n\nPut the signed files here. Send a mail to the office when you are done.\nFiles older than a year are deleted. Ask Anna if you need one back.\n")
        time.sleep(12)
        check("the same readme in fifty folders stays quiet", not room.alerts(), [a["description"] for a in room.alerts()])
        for folder in folders[:5]:
            with open(os.path.join(folder, "open_me.txt"), "w") as f:
                f.write("Your files were encrypted and copied.\nTo get them back you must pay 2 bitcoin.\nIf you do not pay in three days, we publish your data.\n")
        wait(room.alerts, 30)
        time.sleep(5)
        found = room.alerts()
        check("a demand in five folders gives one alert", len(found) == 1 and found[0]["type"] == "ransom_note" and found[0]["severity"] == "HIGH" and "open_me.txt" in found[0]["description"],
              [(a["type"], a["severity"], a["description"]) for a in found] or room.status())


def windows_share():
    """Files that another computer encrypts over a real Windows share, known from record 5145."""
    guid = "/subcategory:{0CCE9244-69AE-11D9-BED3-505054503030}"
    sh("auditpol", "/set", guid, "/success:enable")
    user = os.environ["USERNAME"].lower()
    here = socket.gethostbyname(socket.gethostname())  # 1-SEC leaves out what comes from 127.0.0.1
    sources = {"collectors": {"enabled": True, "sources": [{"type": "windows_events", "groups": ["shares"]}]}}
    for way in ("replaced", "renamed"):
        top = os.path.realpath(tempfile.mkdtemp(prefix="share-"))
        root, name = os.path.join(top, "encryption-share"), "onesec" + way
        docs, mark = os.path.join(root, "documents"), "mark"
        make_documents(docs, 60)
        open(os.path.join(root, mark), "w").close()
        sh("powershell", "-NoProfile", "-Command", f"New-SmbShare -Name {name} -Path '{top}' -FullAccess Everyone | Out-Null")
        there = rf"\\{here}\{name}\encryption-share\documents"
        # Windows does not log the new name of a renamed file, so there the content must say it.
        settings = {"canary_state_file": os.path.join(top, "canaries.json")} | ({"watch_documents": [docs]} if way == "renamed" else {})
        try:
            with Engine({MODULE: settings}, extra=sources) as engine:
                if way == "renamed" and not wait(lambda: engine.evidence(MODULE)["documents"]["folders"][0]["state"] in ("live", "compared"), 60):
                    raise RuntimeError("the folder was not learned")
                time.sleep(5)
                shutil.copytree(os.path.join(there, "team0"), os.path.join(there, "copy"))
                seen = wait(lambda: (lambda s: s if s and s["changes"] >= 10 else None)(engine.evidence(MODULE).get("shares")), 20)
                time.sleep(5)
                check(f"{way}: a folder copied on the share stays quiet", seen and not engine.alerts(MODULE), f"{seen}, {[a['description'] for a in engine.alerts(MODULE)]}")
                if way == "renamed":
                    sh(sys.executable, os.path.abspath(__file__), "--scramble", there, mark)
                else:
                    for base, _, files in os.walk(there):
                        for file in files:
                            with open(os.path.join(base, file + ".k7x2q"), "wb") as f:
                                f.write(os.urandom(9000))
                            os.remove(os.path.join(base, file))
                wait(lambda: engine.alerts(MODULE), 40)
                time.sleep(8)
                found = engine.alerts(MODULE)
                check(f"{way}: one alert with address and user", len(found) == 1 and f"user {user} at {here}" in found[0]["description"],
                      [(a["type"], a["severity"], a["description"]) for a in found] or engine.evidence(MODULE))
        finally:
            sh("powershell", "-NoProfile", "-Command", f"Remove-SmbShare -Name {name} -Force", check_exit=False)
            shutil.rmtree(top, ignore_errors=True)
    sh("auditpol", "/set", guid, "/success:disable")


def share():
    """A real Samba server with full_audit, and smbclient as the other computer."""
    sh("apt-get", "install", "-y", "-qq", "samba", "smbclient", "rsyslog", env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    root = tempfile.mkdtemp(prefix="encryption-share-")
    os.chmod(root, 0o777)
    port = free_port()
    with open("/etc/samba/smb.conf", "w") as f:
        f.write(f"""[global]
server role = standalone server
map to guest = never
[data]
path = {root}
read only = no
force user = root
vfs objects = full_audit
full_audit:prefix = %U|%I
full_audit:success = renameat unlinkat pwrite openat
full_audit:failure = none
full_audit:facility = local5
full_audit:priority = notice
""")
    with open("/etc/rsyslog.d/10-encryption-test.conf", "w") as f:
        f.write(f"""if $programname == "smbd_audit" then @127.0.0.1:{port}\n""")
    sh("useradd", "-M", "anna", check_exit=False)
    sh("smbpasswd", "-a", "-s", "anna", input="throwaway\nthrowaway\n")
    sh("systemctl", "restart", "rsyslog", "smbd")

    def client(*commands):
        return sh("smbclient", "//127.0.0.1/data", "throwaway", "-U", "anna", "-c", "; ".join(commands))

    source = tempfile.mkdtemp(prefix="encryption-source-")
    for n in range(50):
        name = f"{n}." + ("docx", "pdf", "txt", "jpg", "xlsx")[n % 5]
        with open(os.path.join(source, name), "wb") as f:
            f.write(document(name))
    names = sorted(os.listdir(source))
    with Engine({MODULE: {"canary_state_file": os.path.join(root, "..", "share-canaries.json")}},
                extra={"syslog": {"enabled": True, "protocol": "udp", "host": "127.0.0.1", "port": port}}) as engine:
        client(f"lcd {source}", "prompt off", "mput *", "mkdir copy", "cd copy", "mput *")
        seen = wait(lambda: engine.evidence(MODULE).get("shares"), 20)
        check("a copied folder stays quiet", seen and not engine.alerts(MODULE), f"{seen}, {engine.alerts(MODULE)}")
        for start in range(0, len(names), 10):
            client(*[f"rename {n} {n}.k7x2q" for n in names[start:start + 10]])
        alerts = wait(lambda: engine.alerts(MODULE), 20) or []
        time.sleep(3)
        check("a share gives one alert with address and user", len(engine.alerts(MODULE)) == 1 and "user anna at 127.0.0.1" in alerts[0]["description"],
              [a["description"] for a in alerts] or engine.evidence(MODULE))


def backups():
    """Real restic and borg repositories with one old and one new backup."""
    sh("apt-get", "install", "-y", "-qq", "restic", "borgbackup", env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    root = tempfile.mkdtemp(prefix="encryption-backups-")
    data = os.path.join(root, "data")
    make_documents(data, 10)
    env = dict(os.environ, RESTIC_PASSWORD="throwaway", BORG_PASSPHRASE="throwaway", HOME=root)
    old = (datetime.datetime.now() - datetime.timedelta(days=9)).strftime("%Y-%m-%d %H:%M:%S")
    plans = []
    for name, when in (("old", old), ("new", None)):
        repo = os.path.join(root, f"restic-{name}")
        sh("restic", "-r", repo, "init", env=env)
        sh("restic", "-r", repo, "backup", *(["--time", when] if when else []), data, env=env)
        record = repo + ".json"
        with open(record, "w") as f:
            f.write(sh("restic", "-r", repo, "snapshots", "--json", env=env).stdout)
        plans.append({"name": f"restic-{name}", "from": "restic", "path": record, "restore_test_days": 0})
        repo = os.path.join(root, f"borg-{name}")
        sh("borg", "init", "-e", "repokey", repo, env=env)
        sh("borg", "create", *(["--timestamp", when.replace(" ", "T")] if when else []), f"{repo}::pc-{name}", data, env=env)
        record = repo + ".json"
        with open(record, "w") as f:
            f.write(sh("borg", "list", "--json", repo, env=env).stdout)
        plans.append({"name": f"borg-{name}", "from": "borg", "path": record, "restore_test_days": 0})
    with Engine({MODULE: {"backups": plans, "backup_state_file": os.path.join(root, "state.json")}}) as engine:
        states = wait(lambda: (lambda s: s if all(s.values()) else None)({b["name"]: b["checked_at"] and b["state"] for b in engine.evidence(MODULE)["backups"]["list"]}), 20)
        want = {"restic-old": "old", "borg-old": "old", "restic-new": "current", "borg-new": "current"}
        check("the age of real backups is read", states == want, states)
        alerts = wait(lambda: (lambda a: a if len(a) >= 2 else None)(engine.alerts(MODULE, "backup_old")), 10) or []
        check("only the old ones are told", len(alerts) == 2 and len(engine.alerts(MODULE)) == 2, [a["description"] for a in engine.alerts(MODULE)])


def main():
    parts = [quiet]
    if "--quiet-only" not in sys.argv:
        if os.environ.get("GITHUB_ACTIONS") != "true":
            sys.exit("This test encrypts files of its own. It runs only on a throwaway GitHub machine. Use --quiet-only here.")
        parts += [absent, told, decoys, notes] + ([stopped] if NAMED else []) + ({"Linux": [share, backups], "Windows": [windows_share]}.get(SYSTEM) or [])

    def body():
        for part in parts:
            print(f"== {part.__name__}", flush=True)
            try:
                part()
            except Exception as error:  # the other parts still have something to say
                check(part.__name__, False, f"did not finish: {type(error).__name__}: {error}")

    run_row(ROW, body)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--scramble"]:
        scramble(sys.argv[2], sys.argv[3])
    else:
        main()
