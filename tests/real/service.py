"""1-SEC as a real service, and as a real deb and rpm package.

Usage (as administrator, on a CI runner):
  service.py ./1sec-old service ./1sec-new
  service.py ./old.deb packages ./new.deb ./new.tar.gz      (or two rpm files)
  service.py ./1sec full ./1sec                (Linux: with and without --full)

"old" and "new" are this branch built with two version numbers. The computer
must look the same at the end as before the first step.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "server"))
from lib import EXE, check, finish, folder, get, note, part, rc, sh, wait_for  # noqa: E402

OLD, MODE, NEW = EXE, sys.argv[2], str(Path(sys.argv[3]).resolve())
REPO = Path(__file__).resolve().parents[2]
LINUX, MAC, WINDOWS = sys.platform == "linux", sys.platform == "darwin", sys.platform == "win32"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("ONESEC_")} | {"ONESEC_NO_UPDATE": "1", "NO_COLOR": "1"}
VERSIONS = ("0.7.90", "0.7.91")
if LINUX:
    PROGRAM, SETTINGS, DATA = Path("/usr/local/bin/1sec"), Path("/etc/1sec/config.yaml"), Path("/var/lib/1sec")
elif MAC:
    HOME = Path("/Library/Application Support/1-SEC")
    PROGRAM, SETTINGS, DATA = HOME / "bin/1sec", HOME / "config.yaml", HOME / "data"
else:
    HOME = Path(os.environ["ProgramData"]) / "1-SEC"
    PROGRAM, SETTINGS, DATA = Path(os.environ["ProgramFiles"]) / "1-SEC/1sec.exe", HOME / "config.yaml", HOME / "data"


def cli(*args, exe=None, **kw):
    """One command. It never stops the part, because many answers here are refusals."""
    return sh(exe or PROGRAM, *args, ok=False, env=ENV, cwd=folder("cli"), timeout=240, **kw)


def said(done, lines=3):
    return f"exit {done.returncode}: " + " | ".join((done.stdout + done.stderr).strip().splitlines()[-lines:])


def status(exe=None):
    done = cli("service", "status", "--json", exe=exe)
    return json.loads(done.stdout), done.returncode


def answers():
    return get("/live") is not None


def names(folder_path):
    return sorted(p.name for p in Path(folder_path).iterdir())


def computer():
    """What a service or a package could leave behind."""
    if LINUX:
        places = ["/etc", "/usr/bin", "/usr/local/bin", "/var/lib", "/run", "/usr/share/man/man1", "/usr/share/doc",
                  "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants", "/usr/lib/systemd/system"]
        found = {p: [n for n in names(p) if "1sec" in n] for p in places if Path(p).is_dir()}
        found["accounts"] = Path("/etc/passwd").read_text().splitlines()
        found["groups"] = [line.split(":")[0] for line in Path("/etc/group").read_text().splitlines()]
        found["units"] = [line.split()[0] for line in sh("systemctl", "list-unit-files", "--no-legend", "--no-pager").stdout.splitlines()
                          if "1sec" in line]
        found["firewall"] = [line for line in sh("iptables-save", ok=False).stdout.splitlines() if line.startswith("-")] \
            if rc("sh", "-c", "command -v iptables-save") == 0 else []
        found["/usr/local/bin mode"] = oct(Path("/usr/local/bin").stat().st_mode)
    elif MAC:
        found = {p: names(p) for p in ("/Library/LaunchDaemons", "/Library/Application Support", "/usr/local/bin")}
        found["launchd"] = [line.split()[-1] for line in sh("launchctl", "list").stdout.splitlines() if "1-sec" in line]
        found["accounts"] = sorted(sh("dscl", ".", "-list", "/Users").stdout.split())
    else:
        found = {p: names(os.environ[p]) for p in ("ProgramData", "ProgramFiles")}
        found["service"] = rc("sc.exe", "query", "1sec")
        found["event source"] = rc("reg.exe", "query", r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\1-SEC")
        found["accounts"] = sh("net", "user").stdout.split()
    return found


def same(row, before):
    after = computer()
    other = {k: (before[k], after[k]) for k in before if before[k] != after[k]}
    check(row, not other and not answers(), f"compared {', '.join(before)}; different: {other or 'nothing'}")


def listens():
    """The addresses on which the service waits for connections."""
    if LINUX:
        out = sh("ss", "-Hltnp").stdout
        return sorted({line.split()[3] for line in out.splitlines() if '"1sec"' in line})
    if MAC:
        out = sh("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", ok=False).stdout
        return sorted({line.split()[8] for line in out.splitlines() if line.startswith("1sec")})
    pid = str(status()[0].get("pid"))
    out = sh("netstat", "-ano", "-p", "TCP").stdout + sh("netstat", "-ano", "-p", "TCPv6").stdout
    return sorted({line.split()[1] for line in out.splitlines() if line.split()[-1:] == [pid] and ":0 " in line})


def report(kind, summary, details, **extra):
    """Send one event as the administrator, without an API key."""
    event = folder("event") / "event.json"
    event.write_text(json.dumps(dict(extra, id=str(uuid.uuid4()), timestamp=datetime.now(timezone.utc).isoformat(),
                                     source="my_app", module="external", type=kind, severity="INFO", summary=summary,
                                     details=details)), "utf-8")
    return cli("events", "--input", str(event))


def alerts():
    found = json.loads(cli("alerts", "--json", "--limit", "200").stdout)
    return found if isinstance(found, list) else found.get("alerts") or []


def runs_again_after_a_kill(row):
    first = status()[0]["pid"]
    if WINDOWS:
        sh("taskkill", "/F", "/PID", first)
    else:
        os.kill(first, signal.SIGKILL)

    def back():
        pid = status()[0].get("pid")
        return pid not in (None, 0, first) and answers() and pid
    second = wait_for(back, 90)
    check(row, second, f"process {first} was killed; the system started process {second} and it answers")


def add_to_settings():
    with open(SETTINGS, "a", encoding="utf-8") as out:
        out.write("# mine\n")
    return SETTINGS.read_bytes()


# --- 1sec service ------------------------------------------------------------

def service():
    before = computer()
    mode = Path("/usr/local/bin").stat().st_mode if LINUX else None

    with part("SERVICE-01 install asks first"):
        dry = cli("service", "install", "--dry-run", exe=OLD)
        check("SERVICE-01 dry run", dry.returncode == 0 and "dry_run: true" in dry.stdout, said(dry, 1))
        same("SERVICE-01 dry run changes nothing", before)
        refused = cli("service", "install", exe=OLD)
        check("SERVICE-01 no yes", refused.returncode and "--yes" in refused.stderr, said(refused, 1))
        if LINUX and mode & 0o022:  # so it is on GitHub's Ubuntu machines
            refused = cli("service", "install", "--yes", exe=OLD)
            check("SERVICE-01 open folder", refused.returncode and "chmod go-w" in refused.stderr, said(refused, 1))
        same("SERVICE-01 refusals change nothing", before)

    try:
        if LINUX:
            os.chmod("/usr/local/bin", mode & 0o7755)
        running(before)
    finally:
        if PROGRAM.exists():  # a failed part must not leave a service
            note(said(cli("service", "uninstall", "--purge", "--yes", exe=NEW)))
        if LINUX:
            os.chmod("/usr/local/bin", mode & 0o7777)
    same("SERVICE-09 nothing is left", before)


def running(before):
    with part("SERVICE-02 install and run"):
        done = cli("service", "install", "--yes", exe=OLD)
        print(done.stdout + done.stderr)
        now, code = status()
        check("SERVICE-02 runs", done.returncode == 0 and code == 0 and now["answers"] and now["starts_with_the_computer"] and now["made_by"] == "1sec",
              f"{said(done, 1)}; status exit {code}: {now}")
        check("SERVICE-02 warns only", now["blocking"] == "off" and "dry_run: true" in SETTINGS.read_text("utf-8"), f"blocking is {now['blocking']}")
        where = listens()
        check("SERVICE-02 closed to the network", where and all(a.startswith(("127.0.0.1:", "[::1]:")) for a in where), f"waits for connections on {where}")
        rights()
        again = cli("service", "install", "--yes", exe=OLD)
        check("SERVICE-02 install twice", again.returncode == 0 and status()[1] == 0, said(again, 1))

    with part("SERVICE-03 an administrator uses it without a key"):
        sent = report("http_request", "request", {"path": "/item", "method": "GET",
                      "body": "1' UNION SELECT username, password FROM users--"}, source_ip="45.10.0.9")
        wait_for(alerts, 30)
        found = alerts()
        done = cli("alerts", "ack", found[0]["id"]) if found else sent
        check("SERVICE-03 alert and answer", found and done.returncode == 0, f"{len(found)} alerts after an attack on my_app; acknowledge: {said(done, 1)}")
        if LINUX and found:
            other = sh("runuser", "-u", "nobody", "--", PROGRAM, "alerts", "ack", found[0]["id"], ok=False, env=ENV, cwd="/")
            check("SERVICE-03 another account may not", other.returncode, said(other, 1))

    with part("SERVICE-04 it returns after a crash"):
        runs_again_after_a_kill("SERVICE-04 kill")

    with part("SERVICE-05 a newer version"):
        mine = add_to_settings()
        done = cli("service", "install", "--yes", exe=NEW)
        now, code = status()
        version = cli("--version").stdout.split("\n")[0]
        check("SERVICE-05 update", done.returncode == 0 and code == 0 and now["answers"] and VERSIONS[1] in version and SETTINGS.read_bytes() == mine,
              f"{said(done, 1)}; now {version}; settings unchanged={SETTINGS.read_bytes() == mine}")

    with part("SERVICE-06 stop and start"):
        done = cli("service", "stop")
        stopped = not answers() and status()[1] == 3
        time.sleep(15)  # longer than every restart delay
        check("SERVICE-06 stop", done.returncode == 0 and stopped and not answers(), f"{said(done, 1)}; still stopped after 15 s={not answers()}")
        done = cli("service", "start")
        check("SERVICE-06 start", done.returncode == 0 and status()[1] == 0 and answers(), said(done, 1))

    with part("SERVICE-07 the log"):
        if LINUX:
            lines = sh("journalctl", "-u", "1sec", "--no-pager", "-o", "cat").stdout
        else:
            lines = (HOME / "1sec.log").read_text("utf-8", "replace")
        check("SERVICE-07 log", "API server starting" in lines, f"{len(lines.splitlines())} lines")
        if WINDOWS:
            events = sh("wevtutil", "qe", "Application", "/q:*[System[Provider[@Name='1-SEC']]]", "/f:text", "/c:50").stdout
            check("SERVICE-07 event log", "1-SEC" in events and "starts." in events and "SECURITY ALERT" not in events, events[:350])

    if LINUX:
        with part("SERVICE-10 blocking as the docs say"):
            blocking()

    with part("SERVICE-08 uninstall"):
        done = cli("service", "uninstall", "--yes", exe=NEW)
        check("SERVICE-08 settings and data stay", done.returncode == 0 and not PROGRAM.exists() and SETTINGS.exists() and DATA.exists() and not answers(), said(done, 1))
        done = cli("service", "uninstall", "--purge", "--yes", exe=NEW)
        check("SERVICE-08 purge", done.returncode == 0 and not SETTINGS.exists() and not DATA.exists(), said(done, 1))


def rights():
    pid = status()[0]["pid"]
    if LINUX:
        facts = dict(line.split(":\t", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":\t" in line)
        modes = {str(p): oct(p.stat().st_mode & 0o777) for p in (DATA, SETTINGS)}
        check("SERVICE-02 rights", facts["Uid"].split()[0] != "0" and int(facts["CapEff"], 16) == 0 and facts["NoNewPrivs"].strip() == "1"
              and modes == {str(DATA): "0o700", str(SETTINGS): "0o600"}, f"uid {facts['Uid'].split()[0]}, capabilities {facts['CapEff']}, modes {modes}")
        note(sh("systemd-analyze", "security", "1sec.service", "--no-pager", ok=False).stdout.strip().split("\n")[-1])
    elif MAC:
        check("SERVICE-02 rights", HOME.stat().st_mode & 0o777 == 0o700 and HOME.stat().st_uid == 0, f"{HOME} has mode {oct(HOME.stat().st_mode & 0o777)}")
    else:
        have = sh("sc.exe", "qprivs", "1sec").stdout
        acl = sh("icacls", HOME).stdout
        check("SERVICE-02 rights", have.count("Privilege") <= 6 and "SeTcbPrivilege" not in have and "Users" not in acl and "Everyone" not in acl,
              f"{re.findall(r'Se[A-Za-z]+Privilege', have)}; folder: {acl}")


# --- with and without --full ---------------------------------------------------

UNWATCHED = """  ransomware:
    enabled: true
    settings:
      encryption_threshold: 10
      watch_documents: ["/home/anna/Documents", "/home/anna/encryption-trial/documents"]
      stop_program: %s
"""
SENSORS = ("kernel_events", "sensitive_files", "kernel_calls", "hidden_programs")


def evidence(module):
    key = Path("/run/1sec/local-key").read_text().strip()
    for entry in json.loads(get("/api/v1/modules", key))["modules"]:
        if entry["name"] == module:
            return entry["evidence"]
    raise RuntimeError(f"{module} is not listed")


def sensors():
    monitor = evidence("runtime_watcher")["process_monitor"]
    return {name: monitor[name]["state"] for name in SENSORS}


def of(module, kind):
    return [a for a in alerts() if a["module"] == module and a["type"] == kind]


def identity():
    """User and capabilities of the running service, as the kernel tells them."""
    facts = dict(line.split(":\t", 1) for line in Path(f"/proc/{status()[0]['pid']}/status").read_text().splitlines() if ":\t" in line)
    return facts["Uid"].split()[0], int(facts["CapEff"], 16)


def full():
    before = computer()
    mode = Path("/usr/local/bin").stat().st_mode
    os.chmod("/usr/local/bin", mode & 0o7755)
    try:
        with_and_without()
    finally:
        if PROGRAM.exists():
            note(said(cli("service", "uninstall", "--purge", "--yes", exe=NEW)))
        sh("userdel", "-r", "anna", ok=False)
        os.chmod("/usr/local/bin", mode & 0o7777)
    same("FULL-06 nothing is left", before)


def with_and_without():
    trial, tools = Path("/home/anna/encryption-trial"), Path("/opt/encryption-tools")
    with part("FULL-01 the normal service and a folder in /home"):
        sh("useradd", "-m", "anna")
        tools.mkdir(exist_ok=True)
        for name in ("encryption.py", "lib.py"):
            shutil.copy(REPO / "tests/real" / name, tools)
        for place in ("/home/anna/Documents", trial / "documents"):
            sh("/usr/bin/python3", "-B", "-c", "import sys, encryption; encryption.make_documents(sys.argv[1], 800)", place, cwd=tools)
        (trial / "mark-trial").touch()
        sh("chown", "-R", "anna:", "/home/anna")
        done = cli("service", "install", "--yes", "--no-start", exe=OLD)
        SETTINGS.write_text(SETTINGS.read_text().replace("modules:\n", "modules:\n" + UNWATCHED % "true").replace("  dry_run: true", "  dry_run: false"))
        check("FULL-01 installed", done.returncode == 0, said(done, 1))
        done = cli("service", "start")
        now, code = status()
        check("FULL-01 the engine runs", done.returncode == 0 and code == 0 and now["answers"], f"{said(done)}; {now}")
        check("FULL-01 status says what it cannot see", "install --full" in now["sees"], now["sees"])
        uid, caps = identity()
        check("FULL-01 no special rights", uid != "0" and caps == 0, f"uid {uid}, capabilities {caps:x}")
        found = wait_for(lambda: of("ransomware", "watched_folder_away"), 60) or []
        time.sleep(8)
        found = of("ransomware", "watched_folder_away")
        check("FULL-01 one alert", len(found) == 1 and "/home/anna/Documents" in found[0]["description"] and "install --full" in found[0]["description"],
              [a["description"] for a in found])
        note(f"without --full: {sensors()}")

    with part("FULL-02 more rights, after a question"):
        dry = cli("service", "install", "--full", "--dry-run", exe=OLD)
        check("FULL-02 shown before", dry.returncode == 0 and "CapabilityBoundingSet=CAP_" in dry.stdout and "runs as root" in dry.stdout and identity()[0] != "0", said(dry, 6))
        refused = cli("service", "install", "--full", exe=OLD)
        check("FULL-02 not without a yes", refused.returncode and identity()[0] != "0", said(refused, 1))
        mine = SETTINGS.read_bytes()
        done = cli("service", "install", "--full", "--yes", exe=OLD)
        print(done.stdout + done.stderr)
        now, code = status()
        uid, caps = identity()
        everything = int(Path("/proc/1/status").read_text().split("CapEff:\t")[1].split()[0], 16)
        check("FULL-02 root with a list of rights", done.returncode == 0 and code == 0 and uid == "0" and caps and caps != everything and "--full" in now["sees"],
              f"uid {uid}, capabilities {caps:x} of {everything:x}; {now}")
        check("FULL-02 settings stay", SETTINGS.read_bytes() == mine, "the settings file is the same")
        pid = now["pid"]
        for name in ("/usr", "/etc", "/boot"):
            done = sh("nsenter", "-t", pid, "-m", "--", "touch", f"{name}/1sec-trial", ok=False)
            check(f"FULL-02 {name} is closed for writing", done.returncode and "Read-only" in done.stderr, said(done, 1))
        states = wait_for(lambda: (lambda s: s if set(s.values()) == {"observed"} else None)(sensors()), 100) or sensors()
        check("FULL-02 every kernel check works", set(states.values()) == {"observed"}, evidence("runtime_watcher")["process_monitor"])

    with part("FULL-03 what it sees now"):
        sh("cat", "/etc/shadow")
        found = wait_for(lambda: of("runtime_watcher", "sensitive_file_read"), 20) or []
        check("FULL-03 a program read the password file", len(found) == 1 and "/etc/shadow" in found[0]["description"] and "cat" in found[0]["description"],
              [a["description"] for a in found])
        learned = wait_for(lambda: [f["state"] for f in evidence("ransomware")["documents"]["folders"]] == ["live", "live"], 90)
        check("FULL-03 the folders in /home are watched", learned, evidence("ransomware")["documents"])
        time.sleep(3)
        attack = subprocess.Popen(["setpriv", "--reuid", "anna", "--regid", "anna", "--clear-groups", "/usr/bin/python3", "-B", "encryption.py",
                                   "--scramble", str(trial / "documents"), "mark-trial"], cwd=tools)
        code = attack.wait(120)
        left = sum(not p.name.endswith(".k7x2q") for p in (trial / "documents").rglob("*") if p.is_file())
        found = wait_for(lambda: of("ransomware", "encryption_in_progress") or [a for a in alerts() if a["module"] == "ransomware" and a["severity"] == "CRITICAL"], 20) or []
        named = [(a["type"], a["metadata"].get("process_id")) for a in found]
        check("FULL-03 encryption was stopped", code == -signal.SIGKILL and left > 400 and named and named[0][1] == str(attack.pid),
              f"exit {code}, {left} of 800 files saved; alerts {named}, started {attack.pid}")

    with part("FULL-04 an update keeps the rights, and the way back"):
        done = cli("service", "install", "--yes", exe=NEW)
        check("FULL-04 update", done.returncode == 0 and identity()[0] == "0", said(done, 1))
        done = cli("service", "install", "--full=false", "--yes", exe=NEW)
        now, code = status()
        uid, caps = identity()
        check("FULL-04 the small rights again", done.returncode == 0 and code == 0 and now["answers"] and uid != "0" and caps == 0, f"{said(done, 1)}; uid {uid}, capabilities {caps:x}")
        check("FULL-04 the alerts are still there", of("ransomware", "watched_folder_away") and of("runtime_watcher", "sensitive_file_read"), f"{len(alerts())} alerts")
        owners = {p.stat().st_uid for p in [DATA, *DATA.rglob("*")]}
        check("FULL-04 its data belongs to it", owners == {int(uid)}, f"owners {owners}, service {uid}")

    with part("FULL-05 uninstall with the rights"):
        cli("service", "install", "--full", "--yes", exe=NEW)
        check("FULL-05 on again", identity()[0] == "0", status()[0])
        done = cli("service", "uninstall", "--purge", "--yes", exe=NEW)
        check("FULL-05 gone", done.returncode == 0 and not Path("/etc/systemd/system/1sec.service.d").exists() and not answers(), said(done, 2))
    shutil.rmtree(tools, ignore_errors=True)


def blocking():
    """Follow the part "Allow it to block" of docs/service.md word by word."""
    if rc("sh", "-c", "command -v iptables") != 0:
        return note("no iptables here")
    text = (REPO / "docs/service.md").read_text("utf-8")
    drop_in = Path(re.search(r"`(/etc/systemd/system/1sec\.service\.d/\S*blocking\.conf)`", text).group(1))
    drop_in.parent.mkdir()
    drop_in.write_text(re.search(r"```ini\n(.*?)```", text, re.S).group(1))
    kept = SETTINGS.read_text()
    SETTINGS.write_text(kept.replace("  dry_run: true", "  dry_run: false"))
    try:
        sh("systemctl", "daemon-reload")
        cli("service", "stop")
        done = cli("service", "start")
        now = status()[0]
        check("SERVICE-10 on", done.returncode == 0 and now["blocking"] == "on", f"{said(done, 2)}; {now}")

        def rule():
            return rc("iptables", "-w", "-C", "INPUT", "-s", "203.0.113.77", "-j", "DROP") == 0
        for _ in range(15):
            report("auth_failure", "wrong password", {"username": "rtguess", "method": "password"}, source_ip="203.0.113.77")
        placed = wait_for(rule, 30)
        undo = cli("enforce", "undo", "203.0.113.77")
        check("SERVICE-10 block", placed and undo.returncode == 0 and not rule(), f"15 wrong passwords: iptables rule placed={bool(placed)}; {said(undo, 1)}; rule left={rule()}")
    finally:
        print(sh("journalctl", "-u", "1sec", "--no-pager", "-o", "cat", "-n", "30").stdout)
        drop_in.unlink()
        drop_in.parent.rmdir()
        SETTINGS.write_text(kept)
        sh("systemctl", "daemon-reload")
        cli("service", "stop")
        cli("service", "start")
    now, code = status()
    check("SERVICE-10 back", code == 0 and now["answers"] and now["blocking"] == "off", f"without the file again: {now}")


# --- deb and rpm ---------------------------------------------------------------

def packages():
    global PROGRAM
    PROGRAM = Path("/usr/bin/1sec")
    deb = OLD.endswith(".deb")
    apt = ["apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=120"]
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")

    def install(package):
        return sh(*(apt + ["install", package] if deb else ["dnf", "-y", "--nogpgcheck", "install", package]), ok=False, env=env, timeout=300)

    def remove(word="remove"):
        return sh(*(apt + [word, "1sec"] if deb else ["dnf", "-y", "remove", "1sec"]), ok=False, env=env, timeout=300)

    before = computer()
    with part("PACKAGE-01 install starts nothing"):
        done = install(OLD)
        now, code = status()
        check("PACKAGE-01", done.returncode == 0 and code == 3 and now["installed"] and not now["starts_with_the_computer"] and not answers()
              and now["made_by"] == "package" and now["blocking"] == "off", f"{said(done, 2)}; {now}")
        facts = SETTINGS.stat()
        check("PACKAGE-01 settings closed", facts.st_mode & 0o777 == 0o600 and facts.st_uid, f"mode {oct(facts.st_mode & 0o777)}, owner {facts.st_uid}")
        for args in (("service", "install", "--yes"), ("service", "uninstall", "--yes")):
            done = cli(*args)
            check("PACKAGE-01 " + args[1], done.returncode and "package" in done.stderr, said(done, 1))
        if not deb:
            done = sh("rpm", "-V", "1sec", ok=False)
            check("PACKAGE-01 rpm -V", done.returncode == 0, said(done))

    with part("PACKAGE-02 run"):
        done = cli("service", "start")
        now, code = status()
        check("PACKAGE-02 start", done.returncode == 0 and code == 0 and now["answers"] and now["starts_with_the_computer"], f"{said(done, 1)}; {now}")
        rights()
        runs_again_after_a_kill("PACKAGE-02 kill")

    with part("PACKAGE-06 more rights and back"):
        for args, root in ((["--full"], True), (["--full=false"], False)):
            done = cli("service", "install", *args, "--yes")
            check("PACKAGE-06 " + args[0], done.returncode == 0 and (identity()[0] == "0") == root and answers(), f"{said(done, 2)}; uid {identity()[0]}")

    with part("PACKAGE-03 update"):
        mine, first = add_to_settings(), status()[0]["pid"]
        done = install(NEW)
        now = wait_for(lambda: answers() and status()[0], 60) or status()[0]
        version = cli("--version").stdout.split("\n")[0]
        beside = [n for n in names("/etc/1sec") if n != "config.yaml"]
        check("PACKAGE-03 update", done.returncode == 0 and VERSIONS[1] in version and now["answers"] and now["pid"] != first,
              f"{said(done, 1)}; now {version}, process {first} became {now.get('pid')}")
        check("PACKAGE-03 my settings stay", SETTINGS.read_bytes() == mine and beside in (["config.yaml.dpkg-dist"], ["config.yaml.rpmnew"]),
              f"unchanged={SETTINGS.read_bytes() == mine}; the new ones are next to them: {beside}")
        if len(sys.argv) > 4:  # only a whole release has the archive
            with tarfile.open(sys.argv[4]) as archive:
                released = hashlib.file_digest(archive.extractfile("1sec"), "sha256").hexdigest()
            installed = hashlib.sha256(PROGRAM.read_bytes()).hexdigest()
            check("PACKAGE-03 same program as in the archive", installed == released, f"installed {installed}, archive {released}")
        cli("service", "stop")

    with part("PACKAGE-04 remove and purge"):
        cli("service", "start")
        done = remove()
        left = [str(p) for p in (DATA, SETTINGS, Path(str(SETTINGS) + ".rpmsave")) if p.exists()]
        check("PACKAGE-04 remove", done.returncode == 0 and not PROGRAM.exists() and not answers() and str(DATA) in left and len(left) == 2,
              f"{said(done, 1)}; stays: {left}")
        if deb:
            done = remove("purge")
            check("PACKAGE-04 purge", done.returncode == 0 and not DATA.exists() and not SETTINGS.parent.exists(), said(done, 1))
        else:  # the commands of docs/service.md for rpm
            sh("rm", "-rf", "/etc/1sec", "/var/lib/1sec", "/etc/systemd/system/1sec.service.d")
            sh("userdel", "onesec")
    same("PACKAGE-05 nothing is left", before)


if __name__ == "__main__":
    {"service": service, "packages": packages, "full": full}[MODE]()
    finish()
