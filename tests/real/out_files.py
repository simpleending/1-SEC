"""KNOWN-BAD and RULES: real programs started and real files written on a runner.

Hash lists come from ClamAV's own sigtool in its .hsb and .hdb forms. The EICAR
test file is put together at run time, on a throwaway runner only. YARA is run
where YARA_PROGRAM names an installed one.

"out_files.py act" tries what stops and moves: a listed program, and beside it
those that must stay (from the system, named by YARA only, named by a threat
feed only). Then the undo, and lists that change while the engine runs.

Needs SIGTOOL, ONESEC_BIN and GITHUB_ACTIONS.
"""
import glob
import hashlib
import http.server
import json
import os
import platform
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from lib import Engine, check, free_port, run_row, sh, wait

SYSTEM = platform.system()
NAME = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}[SYSTEM]
ROW = "FILES-" + NAME
WINDOWS = SYSTEM == "Windows"
# Process and file paths are compared as the system reports them.
WORK = os.path.realpath(tempfile.mkdtemp(prefix="files-"))
SECONDS = f"47.{secrets.randbelow(9000) + 1000}"


def eicar():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("the test file is made on a throwaway runner only")
    parts = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*")
    return "".join(parts).encode()


def program(name, extra=b""):
    """An ordinary program of this system, copied and made unlike any other."""
    path = os.path.join(WORK, name + (".exe" if WINDOWS else ""))
    if WINDOWS:
        shutil.copyfile(os.path.join(os.environ["SystemRoot"], "System32", "PING.EXE"), path)
    elif SYSTEM == "Linux":
        shutil.copy("/bin/sleep", path)
    else:
        # macOS ends a copied system program, so a small one is compiled.
        source = path + ".c"
        with open(source, "w") as f:
            f.write('#include <unistd.h>\nconst char *id = "%s";\nint main(void) { sleep(48); return !id[0]; }\n'
                    % secrets.token_hex(16))
        sh("cc", "-o", path, source)
    if SYSTEM != "Darwin":
        with open(path, "ab") as f:
            f.write(b"\n" + secrets.token_bytes(32) + extra)
    os.chmod(path, 0o755)
    return path


def start(path):
    arguments = ["-n", "45", "127.0.0.1", "-w", SECONDS.replace(".", "")] if WINDOWS else [SECONDS]
    return subprocess.Popen([path, *arguments], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def digest(path, kind):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, kind).hexdigest()


def sigtool(kind, path, listing):
    """One list line, written by sigtool itself."""
    line = sh(os.environ["SIGTOOL"], "--" + kind, path).stdout.strip()
    fields = line.split(":")
    if len(fields) != 3 or fields[0] != digest(path, kind) or fields[1] != str(os.path.getsize(path)):
        raise RuntimeError(f"sigtool --{kind} wrote {line!r}")
    with open(listing, "a") as f:
        f.write(line + "\n")
    return fields[2]


def main():
    print(sh(os.environ["SIGTOOL"], "--version").stdout.strip(), flush=True)
    hsb, hdb = os.path.join(WORK, "known.hsb"), os.path.join(WORK, "known.hdb")
    watched = os.path.join(WORK, "watched")
    os.makedirs(watched)

    listed = {}  # list kind -> (program, name in the list)
    for kind, listing in (("sha256", hsb), ("sha1", hsb), ("md5", hdb)):
        path = program("bad-" + kind)
        listed[kind] = (path, sigtool(kind, path, listing))
    unlisted = program("ordinary-unlisted")

    sample = os.path.join(WORK, "eicar-sample.com")  # outside the watched folder
    with open(sample, "wb") as f:
        f.write(eicar())
    eicar_name = sigtool("md5", sample, hdb)
    os.unlink(sample)

    settings = {"process_monitor": True, "process_poll_seconds": 1, "watch_paths": [watched], "scan_interval_seconds": 2,
                "realtime_enabled": False, "known_bad_files": {"lists": [hsb, hdb]}}
    yara = os.environ.get("YARA_PROGRAM")
    marked = None
    if yara:
        marker = "ONESEC-OWN-RULE-" + secrets.token_hex(12)
        rule = os.path.join(WORK, "own.yar")
        with open(rule, "w") as f:
            f.write('rule onesec_own_test { strings: $m = "%s" condition: $m }\n' % marker)
        marked = program("yara-marked", marker.encode())
        settings["known_bad_files"].update(yara_program=yara, yara_rules=[rule])
        print("YARA " + sh(yara, "--version").stdout.strip(), flush=True)

    watched_program = program("sigma-target")
    rules = os.path.join(WORK, "rules")
    os.makedirs(rules)
    title = "Own rule: the sigma target program started"
    with open(os.path.join(rules, "own.yml"), "w") as f:
        json.dump({"title": title, "id": str(uuid.uuid4()), "level": "high", "logsource": {"category": "process_creation"},
                   "detection": {"sel": {"Image|endswith": os.sep + os.path.basename(watched_program),
                                         "CommandLine|contains": SECONDS.replace(".", "") if WINDOWS else SECONDS},
                                 "condition": "sel"}}, f)  # JSON is YAML

    engine = Engine({"runtime_watcher": settings}, extra={"rules": {"paths": [rules]}})
    started = []

    def known(path):
        return [a for a in engine.alerts() if a["type"] == "known_malicious_file"
                and os.path.normcase((a.get("metadata") or {}).get("path", "")) == os.path.normcase(path)]

    def expect(row, path, name, severity, words, what):
        wait(lambda: known(path), 30)
        found = known(path)
        meta = found[0]["metadata"] if found else {}
        check(row, len(found) == 1 and found[0]["severity"] == severity and words in found[0]["description"]
              and meta.get("known_as") == name and meta.get("sha256") == digest(path, "sha256"),
              f"{what}: {[(a['severity'], a['metadata'].get('known_as'), a['description'][-90:]) for a in found]}")

    with engine:
        try:
            time.sleep(5)
            control = start(unlisted)
            started.append(control)
            for kind, (path, name) in listed.items():
                started.append(start(path))
            if marked:
                started.append(start(marked))
            started.append(start(watched_program))
            time.sleep(1)
            ended = [p.args[0] for p in started if p.poll() is not None]
            if ended:
                raise RuntimeError(f"the test programs did not stay running: {ended}")
            for kind, (path, name) in listed.items():
                expect(f"{ROW}-{kind}", path, name, "CRITICAL", "on a list of known malicious files",
                       f"a started program listed by {kind} in the {'.hdb' if kind == 'md5' else '.hsb'} form of sigtool")
            if marked:
                expect(f"{ROW}-yara", marked, "onesec_own_test", "HIGH", "matches a YARA rule", "a started program the own YARA rule matches")
            copy = os.path.join(watched, "eicar.com")
            with open(copy, "wb") as f:
                f.write(eicar())
            expect(f"{ROW}-eicar", copy, eicar_name, "CRITICAL", "on a list of known malicious files",
                   f"the EICAR test file written to a watched folder (still there: {os.path.exists(copy)})")
            wait(lambda: [a for a in engine.alerts("custom_rules")], 30)
            time.sleep(3)
            mine = engine.alerts("custom_rules")
            check(f"{ROW}-sigma", len(mine) == 1 and mine[0]["title"] == title and mine[0]["severity"] == "HIGH"
                  and mine[0].get("observation_only") is True,
                  f"own Sigma rule on a real process start: {[(a['title'], a['severity'], a['metadata'].get('process_name')) for a in mine]}")
            check(f"{ROW}-unlisted", not known(unlisted) and control.args[0] == unlisted,
                  f"an unlisted copy that ran beside them: {len(known(unlisted))} alerts")
            evidence = engine.evidence("runtime_watcher")
            print("evidence: " + json.dumps({k: evidence.get(k) for k in ("known_bad_files", "process_monitor")})[:900], flush=True)
            status = engine.get("/api/v1/status").get("custom_rules") or {}
            check(f"{ROW}-status", status.get("loaded") == 1 and status.get("matches") == 1 and not status.get("refused_count"),
                  f"custom_rules in the status: {status}")
        except Exception:
            print(engine.tail(), flush=True)
            raise
        finally:
            for p in started:
                p.kill()
                p.wait(10)


def system_programs():
    """Two unchanged programs of this system, and how to keep them running."""
    if WINDOWS:
        folder = os.path.join(os.environ["SystemRoot"], "System32")
        return ([os.path.join(folder, "PING.EXE"), "-n", "300", "127.0.0.1"], [os.path.join(folder, "waitfor.exe"), "/t", "300", "onesec" + secrets.token_hex(4)])
    return (["/bin/sleep" if SYSTEM == "Darwin" else "/usr/bin/sleep", "300"], ["/usr/bin/tail", "-f", os.devnull])


def serve(text):
    """A list on a web server of this computer, with a certificate of its own."""
    cert, key = os.path.join(WORK, "cert.pem"), os.path.join(WORK, "key.pem")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lists.test",
       "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert, env=dict(os.environ, MSYS_NO_PATHCONV="1"))

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", free_port()), Answer)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return {"url": f"https://localhost:{server.server_port}/files.txt", "ca_file": cert}


def act():
    own = os.path.join(WORK, "own.txt")
    bad, later, foreign = program("bad-listed"), program("listed-later"), program("on-a-feed")
    sums = digest(bad, "sha256")
    of_system, of_system_on_feed = system_programs()

    def write_list(*paths):
        with open(own + ".new", "w") as f:
            f.write("".join(f"{digest(p, 'sha256')} Own.{os.path.basename(p)}\n" for p in paths) or "nothing\n")
        os.replace(own + ".new", own)

    write_list(bad, of_system[0])
    store = os.path.join(WORK, "quarantine")
    known = {"lists": [own]}
    yara, marked = os.environ.get("YARA_PROGRAM"), None
    if yara:
        marker = "ONESEC-OWN-RULE-" + secrets.token_hex(12)
        rule = os.path.join(WORK, "act.yar")
        with open(rule, "w") as f:
            f.write('rule onesec_own_test { strings: $m = "%s" condition: $m }\n' % marker)
        marked = program("yara-marked", marker.encode())
        known.update(yara_program=yara, yara_rules=[rule])
    feed = serve(f"# files\n{digest(foreign, 'md5')}\n{digest(of_system_on_feed[0], 'sha256')}\n")
    policy = {"enabled": True, "actions": [{"action": "kill_process", "min_severity": "CRITICAL"},
                                           {"action": "quarantine_file", "min_severity": "CRITICAL", "params": {"quarantine_dir": store}}]}
    engine = Engine({"runtime_watcher": {"process_monitor": True, "process_poll_seconds": 1, "realtime_enabled": False, "known_bad_files": known},
                     "network_guardian": {"threat_feed": {"downloads": [feed]}}},
                    extra={"enforcement": {"enabled": True, "dry_run": False, "policies": {"runtime_watcher": policy}}})
    started = []

    def run(command):
        p = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(p)
        return p

    def start(path):
        return run([path, "-n", "300", "127.0.0.1"] if WINDOWS else [path, *(["300"] if SYSTEM == "Linux" else [])])

    def same(a, b):
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))

    def told(path):
        return [a for a in engine.alerts("runtime_watcher", "known_malicious_file") if same((a.get("metadata") or {}).get("path", ""), path)]

    def short(path):
        return [(a["severity"], a["title"], a["description"][-260:]) for a in told(path)]

    def records(action, path):
        rows = engine.get("/api/v1/enforce/history?limit=200").get("records") or []
        ids = {a["id"] for a in told(path)}
        return [r for r in rows if r["action"] == action and r["alert_id"] in ids]

    def stays(row, p, severity, words):
        path = p.args[0]
        wait(lambda: told(path), 40)
        time.sleep(3)
        found = told(path)
        tried = [(r["action"], r["status"], r.get("error")) for action in ("kill_process", "quarantine_file") for r in records(action, path)]
        check(f"{ROW}-{row}", len(found) == 1 and found[0]["severity"] == severity and words in found[0]["description"] and p.poll() is None and os.path.exists(path),
              f"exit {p.poll()}, file there: {os.path.exists(path)}, {short(path)}, {tried}")

    def status():
        return engine.evidence("runtime_watcher")["known_bad_files"]

    with engine:
        try:
            if not wait(lambda: '"Kind": "list"' in json.dumps(engine.get("/api/v1/modules")), 40):
                raise RuntimeError("the feed was not downloaded")
            time.sleep(4)
            p = start(bad)
            gone = wait(lambda: not os.path.exists(bad), 40)
            ended = wait(lambda: p.poll() is not None, 10)
            kept = [f for f in glob.glob(os.path.join(store, "**"), recursive=True) if os.path.isfile(f) and digest(f, "sha256") == sums]
            kills, moves = records("kill_process", bad), records("quarantine_file", bad)
            if SYSTEM == "Darwin":  # the guide says that programs are stopped on Linux and Windows only
                check(f"{ROW}-moved", gone and not ended and len(kept) == 1 and [r["status"] for r in moves] == ["SUCCESS"], f"{kept}, {moves}, {kills}")
            else:
                check(f"{ROW}-stopped-and-moved", gone and ended and len(kept) == 1 and [r["status"] for r in kills + moves] == ["SUCCESS"] * 2, f"exit {p.poll()}, {kept}, {kills}, {moves}")
            check(f"{ROW}-one-alert", len(told(bad)) == 1 and told(bad)[0]["severity"] == "CRITICAL", short(bad))

            stays("system-stays", run(of_system), "CRITICAL", "on a list of known malicious files")
            if marked:
                stays("yara-stays", start(marked), "HIGH", "matches a YARA rule")
            stays("feed-only-tells", start(foreign), "HIGH", "is on a threat feed: localhost")
            stays("feed-wrong-about-the-system", run(of_system_on_feed), "INFO", "the list is probably wrong")

            # The list changes while the engine runs: one hash goes, another one comes.
            free = start(later)
            time.sleep(5)
            check(f"{ROW}-not-listed-yet", not told(later) and free.poll() is None, short(later))
            free.kill()
            free.wait(10)
            before = status()["lists_read_at"]
            write_list(later)
            read = wait(lambda: status()["lists_read_at"] != before, 100, 1)
            check(f"{ROW}-list-read-again", read and status()["known_hashes"] == 1, status())
            code, answer = engine.api("POST", "/api/v1/enforce/rollback/" + (moves[0]["id"] if moves else "none"))
            check(f"{ROW}-undo", code == 202 and wait(lambda: os.path.exists(bad), 10) and digest(bad, "sha256") == sums, f"{code} {answer}")
            p = start(bad)
            time.sleep(6)
            check(f"{ROW}-free-after-the-undo", p.poll() is None and os.path.exists(bad) and len(told(bad)) == 1, short(bad))
            start(later)
            check(f"{ROW}-new-hash-works", wait(lambda: not os.path.exists(later), 40) and len(told(later)) == 1, short(later))

            write_list()
            unread = wait(lambda: engine.alerts("runtime_watcher", "known_files_unread"), 100, 1) or []
            check(f"{ROW}-broken-list", len(unread) == 1 and unread[0]["severity"] == "LOW" and status()["known_hashes"] == 1, f"{[a['description'] for a in unread]}, {status()}")
        except Exception:
            print(engine.tail(), flush=True)
            raise
        finally:
            for p in started:
                if p.poll() is None:
                    p.kill()
                p.wait(10)


run_row(ROW, act if sys.argv[1:] == ["act"] else main)
