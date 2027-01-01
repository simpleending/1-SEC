"""1sec restore against real copies: ZFS, snapper on Btrfs, shadow copies of Windows, restic and borg.

Usage on a throwaway machine, as root or administrator: restore_copies.py zfs|snapper|shadow|restic|borg

A folder with a few thousand files and odd names is copied three times by the
real program. Before the third copy, files are encrypted, deleted and added. The
truth is the SHA-256 of every file, taken before.
"""
import datetime
import hashlib
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

from lib import BIN, check, run_row, sh, wait

KIND = sys.argv[1]
ROW = f"restore {KIND}"
WINDOWS, MAC = os.name == "nt", sys.platform == "darwin"
LINUX = not WINDOWS and not MAC
WORK = os.path.realpath(tempfile.mkdtemp(prefix="restore-"))
# The person who restores works in another time zone than the computer that made the copies.
MADE_IN, LOOKED_AT_IN = "Asia/Kolkata", "America/Bogota"  # without summer time
ZONE = datetime.timezone(datetime.timedelta(hours=5.5 if WINDOWS else -5))
ENV = dict({k: v for k, v in os.environ.items() if not k.startswith(("ONESEC_", "RESTIC_", "BORG_"))}, NO_COLOR="1", TZ=LOOKED_AT_IN)
ENCRYPTED, RENAMED, DELETED, ADDED = 40, 25, 10, 3
CHANCE = random.Random(20270102)
PASSWORD = os.path.join(WORK, "password.txt")


def long(path):
    return "\\\\?\\" + os.path.abspath(path) if WINDOWS else path


def write(folder, name, data):
    path = long(os.path.join(folder, *name.split("/")))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def random_bytes(count):
    """The same in each run. One in about 10,000 random files begins by chance like a known format, and 1-SEC cannot see that."""
    return CHANCE.randbytes(count)


def build(folder):
    """Ordinary files that must not look encrypted, and everything that is odd."""
    for n in range(3000):
        write(folder, f"many/d{n // 100:02d}/table {n:04d}.csv", "".join(f"{n},{k},row {k} of an ordinary table\n" for k in range(n % 90 + 1)).encode())
    with zipfile.ZipFile(os.path.join(WORK, "report.docx"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:document>" + "An ordinary report. " * 4000 + "</w:document>")
        z.writestr("media/noise.bin", random_bytes(50_000))
    with open(os.path.join(WORK, "report.docx"), "rb") as f:
        write(folder, "docs/report.docx", f.read())
    write(folder, "docs/plan.txt", b"first plan\n")
    write(folder, "docs/big.log", b"2027-01-02 12:00:00 an ordinary line of a log\n" * 700_000)
    write(folder, "docs/empty.txt", b"")
    for n, name in enumerate([".hidden", "with  two spaces.txt", "-rf.txt", "gr\u00fc\u00df \u65e5\u672c\u8a9e \U0001f600.txt", "50%.txt", "%TEMP%.txt", "$HOME.txt",
                              "a;b & c'd.txt", "sh:script.txt" if not WINDOWS else "sh.txt", "[1]{2}.txt", "no ending", "x" * 200 + ".txt", "#1.txt"]):
        write(folder, "odd/" + name, f"odd {n}\n".encode() * (n + 1))
    write(folder, "/".join(["deep folder with a long name"] * 12) + "/end.txt", b"at the end of a long path\n")
    os.makedirs(long(os.path.join(folder, "empty folder", "another")))
    if not WINDOWS:
        for n, name in enumerate(["two\nlines.txt", "back\\slash.txt", 'quote".txt', "star*?.txt", "end. ", "tab\t.txt"]):
            write(folder, "odd/" + name, f"unix {n}\n".encode())
        write(folder, "links/one name.txt", b"a file with two names\n")
        os.link(os.path.join(folder, "links/one name.txt"), os.path.join(folder, "links/other name.txt"))
        os.mkfifo(os.path.join(folder, "links/pipe"))
        with open(os.path.join(folder, "docs/holes.img"), "wb") as f:
            f.truncate(5_000_000)
            f.seek(3_000_000)
            f.write(b"data between holes")
        write(folder, "case/Name.txt", b"capital\n")
        write(folder, "case/name.txt", b"small letters\n")
    if LINUX:  # names from before UTF-8
        write(folder, os.fsdecode(b"old/caf\xe9.txt"), b"a name in Latin-1\n")
        write(folder, os.fsdecode(b"old/r\xe9sum\xe9s/inside.txt"), b"a folder with a name in Latin-1\n")
    outside = os.path.join(WORK, "outside")
    write(outside, "secret.txt", b"not in the folder\n")
    os.symlink("../docs/plan.txt", os.path.join(folder, "odd", "link to a file"))
    os.symlink(outside, os.path.join(folder, "odd", "link to a folder"), target_is_directory=True)
    os.symlink("nowhere", os.path.join(folder, "odd", "broken link"))
    if WINDOWS:
        sh("cmd", "/c", "mklink", "/J", os.path.join(folder, "odd", "junction"), outside)


# A pipe, or on Windows a junction: 1-SEC does not call it a link, and restic does.
LINKS, ODD = (4, 0) if WINDOWS and KIND == "restic" else (3, 1)
SECOND = {"links/one name.txt", "links/other name.txt"}
PAIR = {"case/Name.txt", "case/name.txt"}


def state(folder):
    """name -> (SHA-256, time) of every ordinary file, without the snapshots."""
    out = {}
    for here, folders, files in os.walk(long(folder)):
        folders[:] = [f for f in folders if f not in (".zfs", ".snapshots") and not os.path.islink(os.path.join(here, f))
                      and not (WINDOWS and os.path.isjunction(os.path.join(here, f)))]
        for name in files:
            path = os.path.join(here, name)
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode):
                with open(path, "rb") as f:
                    out[os.path.relpath(path, long(folder)).replace(os.sep, "/")] = (hashlib.file_digest(f, "sha256").hexdigest(), info.st_mtime)
    return out


def same(a, b, seconds=2):
    return a.keys() == b.keys() and all(a[k][0] == b[k][0] and abs(a[k][1] - b[k][1]) <= seconds for k in a)


def attack(folder):
    """What ransomware leaves. The bytes are only random."""
    for n in range(ENCRYPTED):
        write(folder, f"many/d00/table {n:04d}.csv", random_bytes(6000 + n))
    for n in range(200, 200 + RENAMED):
        name = f"many/d02/table {n:04d}.csv"
        os.remove(os.path.join(folder, *name.split("/")))
        write(folder, name + ".locked", random_bytes(5000))
    for n in range(300, 300 + DELETED):
        os.remove(os.path.join(folder, "many", "d03", f"table {n:04d}.csv"))
    for n in range(ADDED):
        write(folder, f"many/d0{n}/READ ME.txt", b"All your files are gone, in this test.\n")


# --- the programs that make the copies

def maker(*command, **more):
    print("$", *command, flush=True)
    return sh(*command, encoding="utf-8", errors="replace", **more)


class ZFS:
    args = []

    def setup(self):
        image = os.path.join(WORK, "pool.img")
        sh("truncate", "-s", "1G", image)
        maker("zpool", "create", "rtpool", image)
        maker("zfs", "create", "rtpool/user data")
        self.top = "/rtpool/user data"
        return self.top + "/my files [x]"

    def copy(self, name):
        maker("zfs", "snapshot", f"rtpool/user data@{name}")
        return "zfs:" + name


class Snapper:
    args = []

    def setup(self):
        sh("timedatectl", "set-timezone", MADE_IN)
        image, self.top = os.path.join(WORK, "btrfs.img"), "/mnt/rt"
        sh("truncate", "-s", "1G", image)
        sh("mkfs.btrfs", "-q", image)
        os.makedirs(self.top, exist_ok=True)
        sh("mount", "-o", "loop", image, self.top)
        maker("snapper", "-c", "rt", "create-config", self.top)
        return self.top + "/my files [x]"

    def copy(self, name):
        number = maker("snapper", "-c", "rt", "create", "-p", "-d", f"nightly <{name}> & more").stdout.strip()
        with open(f"{self.top}/.snapshots/{number}/info.xml") as f:
            print(re.search(r"<date>.*</date>", f.read()).group(), "and the clock says", time.strftime("%F %T", time.gmtime()), "UTC", flush=True)
        return "snapper:" + number


class Shadow:
    args = []
    top = None

    def setup(self):
        for service in ("VSS", "swprv"):
            sh("sc.exe", "config", service, "start=", "demand")
        return "C:\\rt data\\my files [x]"

    def copy(self, name):
        done = maker("vssadmin", "create", "shadow", "/for=C:")
        return "shadow:" + re.search(r"HarddiskVolumeShadowCopy(\d+)", done.stdout).group(1)


class Program:
    top = None

    def setup(self):
        with open(PASSWORD, "w") as f:
            f.write(os.urandom(12).hex())
        self.repo = os.path.join(WORK, "repository")
        if WINDOWS:
            return "C:\\rt data\\my files [x]"
        if not MAC:
            return os.path.join(WORK, "data", "my files [x]")
        # A disk with names that differ only in capital letters. The system disk has none.
        sh("hdiutil", "create", "-size", "600m", "-fs", "Case-sensitive APFS", "-volname", "rtcase", "-type", "SPARSE", os.path.join(WORK, "case"))
        sh("hdiutil", "attach", os.path.join(WORK, "case.sparseimage"))
        return "/Volumes/rtcase/my files [x]"


class Restic(Program):
    def setup(self):
        folder = super().setup()
        self.exe = os.environ.get("RESTIC_BIN") or shutil.which("restic")
        ENV.update(RESTIC_REPOSITORY=self.repo, RESTIC_PASSWORD_FILE=PASSWORD)
        self.args, self.folder = ["--with", self.exe if os.environ.get("RESTIC_BIN") else "restic"], folder
        print(maker(self.exe, "version").stdout, flush=True)
        maker(self.exe, "init", env=ENV)
        return folder

    def copy(self, name):
        done = maker(self.exe, "backup", "--json", self.folder, env=dict(ENV, TZ=MADE_IN))
        return "restic:" + json.loads(done.stdout.strip().splitlines()[-1])["snapshot_id"][:8]


class Borg(Program):
    def setup(self):
        folder = super().setup()
        self.exe = os.environ.get("BORG_BIN") or shutil.which("borg")
        ENV.update(BORG_REPO=self.repo, BORG_PASSCOMMAND=f"cat {PASSWORD}")
        self.args, self.folder = ["--with", self.exe if os.environ.get("BORG_BIN") else "borg"], folder
        print(maker(self.exe, "--version").stdout, flush=True)
        maker(self.exe, "init", "--encryption=repokey", env=ENV)
        return folder

    def copy(self, name):
        name = f"host-2027.01.02T10:00-{name}"
        maker(self.exe, "create", "::" + name, self.folder, env=dict(ENV, TZ=MADE_IN))
        return "borg:" + name


# --- 1-SEC

def restore(source, *args, env=None, quiet=False):
    began = time.monotonic()
    done = subprocess.run([BIN, "restore", *args, *source.args], capture_output=True, encoding="utf-8", errors="replace", env=env or ENV, cwd=WORK, stdin=subprocess.DEVNULL, timeout=600)
    text = done.stdout + done.stderr
    lines = text.strip().splitlines()
    print(f"$ 1sec restore {' '.join(args)}: exit {done.returncode}, {time.monotonic() - began:.1f} s\n" + "\n".join("    " + line[:200] for line in lines[:60]), flush=True)
    return done.returncode, text


def number(text, words):
    found = re.search(rf"(\d+) {words}", text)
    return int(found.group(1)) if found else 0


def counts(text):
    return {"files": number(text, "files, "), "same": number(text, "files have the same size"), "changed": number(text, "files have another size"),
            "missing": number(text, "files are only in the copy"), "new": number(text, "files are only in the folder now"),
            "links": number(text, "not copied: a link"), "special": number(text, "not copied: not an ordinary"), "unreadable": number(text, "not copied: could not be read"),
            "suspicious": number(text, "files hold random bytes")}


def moment(t):
    return datetime.datetime.fromtimestamp(t, ZONE).strftime("%Y-%m-%d %H:%M:%S")


def same_numbers(row, text, **expected):
    got = counts(text)
    return check(f"{ROW} {row}", got == expected, f"{got}" + ("" if got == expected else f", expected {expected}"))


def same_files(row, code, text, target, truth):
    """Every file is there with its content, or the report names it."""
    got = state(target) if os.path.isdir(target) else {}
    left = truth.keys() - got.keys()
    allowed = (len(SECOND & left) <= 1 and len(PAIR & left) <= MAC and left <= SECOND | PAIR
               and number(text, "not copied: another file has the same name") == len(PAIR & left)
               and number(text, "not copied: a link") == LINKS + len(SECOND & left))
    wrong = [n for n in got if n not in truth or got[n][0] != truth[n][0] or abs(got[n][1] - truth[n][1]) > 2]
    check(f"{ROW} {row}", code == 0 and allowed and got and not wrong and f"{len(got)} files" in text,
          f"exit {code}, {len(got)} of {len(truth)} files with the right SHA-256 and time, left out {sorted(left)}, wrong {wrong[:5]}")


def body():
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace", line_buffering=True)
    source = {"zfs": ZFS, "snapper": Snapper, "shadow": Shadow, "restic": Restic, "borg": Borg}[KIND]()
    if WINDOWS:
        sh("tzutil", "/s", "India Standard Time")
    on_disk = not isinstance(source, Program)
    folder = source.setup()
    build(folder)
    states, ids, times = [], [], []

    def copy(name):
        states.append(state(folder))
        began = time.time()
        ids.append(source.copy(name))
        times.append((began, time.time()))
        time.sleep(2.5)

    engine = None
    if KIND == "zfs":
        from out_common import Source
        engine = Source(os.path.join(WORK, "engine"), [])
        engine.start()
    copy("c1")
    write(folder, "docs/plan.txt", b"second plan, a little longer\n")
    copy("c2")
    alert = engine.raise_alerts(1)[0]["id"] if engine else None
    attacked = time.time()
    time.sleep(1.5)
    attack(folder)
    copy("c3")
    first, second, third = states
    total = len(second)
    print(f"{total} files, {ids}", flush=True)

    # list
    code, text = restore(source, "list", folder, "--before", moment(attacked))
    rows = {i: (datetime.datetime.strptime(t, "%Y-%m-%d %H:%M:%S %z").timestamp(), rest) for i, t, rest in
            re.findall(rf"^[\s│]*(\w+:\S+)[\s│]+(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d\d:\d\d)\s*(.*)$", text, re.M)}
    right = [i in rows and a - 1 <= rows[i][0] <= b + 1 for i, (a, b) in zip(ids, times)]
    check(f"{ROW} list", code == 0 and right == [True] * 3 and [i for i in rows if i in ids] == ids[::-1], f"all three copies with the right time, newest first: {right}")
    check(f"{ROW} list --before", [i for i, (_, rest) in rows.items() if "the last one before" in rest] == [ids[1]], f"the mark is at {ids[1]}")
    code, text = restore(source, "list", folder, "--before", "2020-01-01")
    check(f"{ROW} list nothing older", code == 0 and "No copy is older than" in text, f"exit {code}")
    if engine:
        code, text = restore(source, "list", folder, "--alert", alert, "--config", engine.path, env=dict(ENV, ONESEC_API_KEY=engine.key))
        marked = [line for line in text.splitlines() if "the last one before" in line]
        check(f"{ROW} list --alert", code == 0 and len(marked) == 1 and ids[1] in marked[0], f"{marked}")
        engine.stop()

    # preview. restic and borg write names that are not UTF-8 in another way, so they count as missing here and new there.
    strange = 2 if LINUX and not on_disk else 0
    second_name = 1 if KIND == "borg" else 0
    odd = dict(links=LINKS + second_name, special=ODD, unreadable=0)
    files = total - second_name
    hit = ENCRYPTED + RENAMED + DELETED
    code, text = restore(source, "preview", folder, "--before", moment(attacked))
    same_numbers("preview of the copy before", text, files=files, same=files - hit - strange, changed=ENCRYPTED, missing=RENAMED + DELETED + strange,
                 new=RENAMED + ADDED + strange, suspicious=0, **odd)
    code, text = restore(source, "preview", folder, "--copy", ids[0])
    same_numbers("preview of an older copy", text, files=files, same=files - hit - 1 - strange, changed=ENCRYPTED + 1, missing=RENAMED + DELETED + strange,
                 new=RENAMED + ADDED + strange, suspicious=0, **odd)
    after = files - DELETED + ADDED
    code, text = restore(source, "preview", folder, "--copy", ids[2])
    same_numbers("preview of the copy after", text, files=after, same=after - strange, changed=0, missing=strange, new=strange,
                 suspicious=ENCRYPTED + RENAMED if on_disk else 0, **odd)
    if source.top:
        code, text = restore(source, "preview", source.top, "--copy", ids[1])
        same_numbers("preview of the whole file system", text, files=files, same=files - hit, changed=ENCRYPTED, missing=RENAMED + DELETED, new=RENAMED + ADDED, suspicious=0, **odd)

    # copy
    def target(name):
        return os.path.join(WORK, "back " + name)

    code, text = restore(source, "copy", folder, "--before", moment(attacked), "--to", target("2"))
    same_files("copy before the attack", code, text, target("2"), second)
    check(f"{ROW} ordinary files get no warning", "may be encrypted" not in text, "no warning about a copy from before the attack")
    check(f"{ROW} empty folder", os.path.isdir(os.path.join(target("2"), "empty folder", "another")), "an empty folder is there again")
    if not WINDOWS:
        modes = {oct(os.lstat(os.path.join(here, n)).st_mode & 0o777) for here, _, names in os.walk(target("2")) for n in names}
        check(f"{ROW} rights", modes == {"0o600"}, f"only the owner can read the files: {modes}")
    code, text = restore(source, "copy", folder, "--copy", ids[0], "--to", target("1"))
    same_files("copy of the first", code, text, target("1"), first)
    code, text = restore(source, "copy", folder, "--copy", ids[2], "--to", target("3"))
    same_files("copy after the attack", code, text, target("3"), third)
    check(f"{ROW} warning", number(text, "files hold random bytes") == ENCRYPTED + RENAMED, f"{number(text, 'files hold random bytes')} files look encrypted, {ENCRYPTED + RENAMED} are")

    # refusals
    for row, words, args in (("not empty", "is not empty", ("copy", folder, "--copy", ids[1], "--to", target("2"))),
                             ("inside", "lies in the folder that you want back", ("copy", folder, "--copy", ids[1], "--to", os.path.join(folder, "new"))),
                             ("unknown copy", "holds this folder", ("preview", folder, "--copy", ids[1][:-1] + "zz")),
                             ("no time", "is not a time such as", ("list", folder, "--before", "yesterday"))):
        code, text = restore(source, *args)
        check(f"{ROW} refused, {row}", code == 1 and words in text, f"exit {code}")
    check(f"{ROW} folder not touched", same(state(folder), third, 0), "after all this, the folder is as it was")

    # Ransomware can rename or delete the whole folder.
    os.rename(folder, folder + ".gone")
    code, text = restore(source, "preview", folder, "--copy", ids[1])
    same_numbers("preview without the folder", text, files=files, same=0, changed=0, missing=files, new=0, suspicious=0, **odd)
    code, text = restore(source, "copy", folder, "--copy", ids[1], "--to", target("4"))
    same_files("copy without the folder", code, text, target("4"), second)

    if isinstance(source, Program):
        elsewhere = {k: v for k, v in ENV.items() if k not in ("RESTIC_REPOSITORY", "BORG_REPO")}
        code, text = restore(source, "list", folder, "--repo", source.repo, env=elsewhere)
        check(f"{ROW} --repo", code == 0 and all(i in text for i in ids), f"exit {code}")
        began = time.monotonic()  # borg alone can need half a minute when the computer does not find its own name in DNS
        maker(source.exe, *(("snapshots",) if KIND == "restic" else ("list", "::")), env=ENV)
        usual, began = time.monotonic() - began, time.monotonic()
        code, text = restore(source, "list", folder, env={k: v for k, v in ENV.items() if "PASS" not in k})
        check(f"{ROW} no password", code == 1 and time.monotonic() - began < usual + 20 and not any(i in text for i in ids), f"exit {code} after {time.monotonic() - began:.0f} s; with the password the program alone needs {usual:.0f} s")
        if KIND == "restic":
            check(f"{ROW} no lock left", not os.listdir(os.path.join(source.repo, "locks")), "the repository holds no lock")


if __name__ == "__main__":
    run_row(ROW, body)
