"""KNOWN-BAD and RULES: real programs started and real files written on a runner.

Hash lists come from ClamAV's own sigtool in its .hsb and .hdb forms. The EICAR
test file is put together at run time, on a throwaway runner only. YARA is run
where YARA_PROGRAM names an installed one.

Needs SIGTOOL, ONESEC_BIN and GITHUB_ACTIONS.
"""
import glob
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid

from lib import Engine, check, run_row, sh, wait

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


run_row(ROW, main)
