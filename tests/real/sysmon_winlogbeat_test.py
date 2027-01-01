"""RUNTIME-03: Sysmon events written as JSON lines by Winlogbeat OSS."""

import glob
import hashlib
import os
import re
import time
import zipfile

from harness import HOST, Engine, check, fetch, file_lines, main, note, raw, sh
from sysmon_common import (CHANNEL, certutil, certutil_alert, install_sysmon, local_web, ordinary, remove_sysmon,
                           run_key, run_key_alert, written)

ROW = "RUNTIME-03 winlogbeat"
VERSION = "9.6.0"
URL = f"https://artifacts.elastic.co/downloads/beats/winlogbeat/winlogbeat-oss-{VERSION}-windows-x86_64.zip"
SHA256 = "578ca2010e480ab9f3b4afa40bee0f8e74c42f4abb647c431d8c9c95bb265c77"
# Elastic publishes SHA-512 for the same file.
SHA512 = ("acde88f1442f9fabefad55f60737d07cfa11fedf404df5e45245c6de40debe05"
          "1c23f3e39e48a9a17937704c91d96178e3b738c1eb4099be77e3d73f8eefb555")
HOME = r"C:\Program Files\Winlogbeat"
OUT = r"C:\winlogbeat-out"
PATTERN = OUT + r"\winlogbeat*.ndjson"


def configure(extra=""):
    with open(os.path.join(HOME, "winlogbeat.yml"), "w") as f:
        f.write(f"winlogbeat.event_logs:\n  - name: {CHANNEL}\n\n"
                f"output.file:\n  path: '{OUT}'\n  filename: winlogbeat\n{extra}")


def install():
    archive = fetch(URL, "downloads/winlogbeat.zip", SHA256)
    with open(archive, "rb") as f:
        if hashlib.sha512(f.read()).hexdigest() != SHA512:
            raise RuntimeError("the download differs from Elastic's published SHA-512")
    zipfile.ZipFile(archive).extractall("downloads/wlb")
    sh(f"New-Item -ItemType Directory -Force '{HOME}', '{OUT}' | Out-Null; "
       f"Copy-Item -Recurse -Force 'downloads\\wlb\\winlogbeat-*\\*' '{HOME}'")
    configure()
    sh(f"Set-Location '{HOME}'; powershell -ExecutionPolicy Bypass -File .\\install-service-winlogbeat.ps1; "
       "Set-Service winlogbeat -StartupType Manual")
    test_config = sh(f"& '{HOME}\\winlogbeat.exe' test config -c '{HOME}\\winlogbeat.yml' --path.home '{HOME}'", ok=False)
    check(f"C04 {ROW} install", "OK" in test_config, f"install-service-winlogbeat.ps1; test config says {test_config.strip()[-80:]}")


def files():
    found = sorted(glob.glob(PATTERN), key=os.path.getmtime)
    note(f"Winlogbeat output files: {[os.path.basename(p) for p in found]}")
    return found


def wait_file(seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if glob.glob(PATTERN):
            return
        time.sleep(1)
    raise RuntimeError("Winlogbeat wrote no file")


def follow(row):
    """Starts the engine on a path with a wildcard, which must follow Winlogbeat's newest file.

    Winlogbeat has written a file and is stopped, so the path matches a file at start."""
    before = sum(1 for path in glob.glob(PATTERN) for _ in open(path, "rb"))
    engine = Engine([("sysmon", PATTERN)]).start()
    try:
        engine.wait_open()
        opened = True
    except RuntimeError:
        opened = False
    check(f"{row} wildcard path", opened, f"the reader opens {PATTERN}: {engine.rows()[0]['reader_state']}/"
                                         f"{engine.rows()[0]['reason']}")
    return engine, before


def first_file():
    sh("Start-Service winlogbeat")
    wait_file()
    time.sleep(10)
    sh("Stop-Service winlogbeat")


def missed(row, alert, marker):
    """Prints Winlogbeat's own line about a command whose alert did not come."""
    if not alert:
        raw(f"{row}, the command Winlogbeat did write", [PATTERN], f"{marker}.txt", '"winlog"')


def test():
    install_sysmon()
    install()
    web = local_web()
    first_file()
    names = [os.path.basename(p) for p in files()]
    check(f"{ROW} file name", all(re.fullmatch(r"winlogbeat-\d{8}(-\d+)?\.ndjson", n) for n in names) and bool(names),
          f"Winlogbeat names its file output by date, so no fixed path follows it: {names}")
    engine, before = follow(ROW)
    sh("Start-Service winlogbeat")
    time.sleep(10)

    engine.quiet(f"{ROW} quiet", 60, ordinary)

    certutil("alpha")
    first = engine.expect(f"{ROW} alert", "certutil -urlcache from this computer", certutil_alert("alpha"))
    if first:
        a = first[0]
        meta = a.get("metadata", {})
        check(f"{ROW} names", "certutil" in a["description"].lower() and meta.get("process_host", "").lower().startswith(HOST.lower()),
              f"host={meta.get('process_host')} program, command and parent in the text: {a['description'][:300]}")
    run_key("onesec-alpha")
    persisted = engine.expect(f"{ROW} run key alert", "Run entry with an encoded command", run_key_alert("onesec-alpha"))
    engine.observed(f"{ROW} report", "sysmon", first + [a for a in persisted if a["metadata"].get("runtime_event_source") != "runtime_start_watch"])

    sh("Stop-Service winlogbeat")
    engine.settle()
    engine.account(f"{ROW} first file", file_lines(PATTERN) - before)

    # A restart with Winlogbeat's default settings.
    certutil("bravo")
    sh("Start-Service winlogbeat")
    time.sleep(20)
    files()
    certutil("charlie")
    missed("after restart", engine.expect(f"{ROW} after restart", "certutil after Winlogbeat restarted",
                                          certutil_alert("charlie"), seconds=60), "charlie")
    sh("Stop-Service winlogbeat")
    engine.settle()
    engine.account(f"{ROW} restart", file_lines(PATTERN) - before)
    engine.stop()

    # The same with rotation on start switched off, so a restart keeps the file,
    # and a small rotation size so one rotation happens during the test.
    sh(f"Remove-Item '{OUT}\\*' -Force")
    configure("  rotate_on_startup: false\n  rotate_every_kb: 2048\n  number_of_files: 20\n")
    first_file()
    second, before = follow(f"{ROW} no-rotate-on-start")
    sh("Start-Service winlogbeat")
    time.sleep(10)
    certutil("delta")
    second.expect(f"{ROW} no-rotate-on-start alert", "certutil with rotate_on_startup false", certutil_alert("delta"))
    sh("Restart-Service winlogbeat")
    time.sleep(10)
    certutil("echo")
    second.expect(f"{ROW} no-rotate-on-start restart", "certutil after a restart that keeps the file", certutil_alert("echo"))
    for _ in range(40):
        sh("1..25 | ForEach-Object { cmd /c exit 0 }", ok=False)
        if len(glob.glob(PATTERN)) > 1:
            break
    time.sleep(10)
    rotated = files()
    certutil("foxtrot")
    missed("after rotation", second.expect(f"{ROW} after rotation", "certutil after Winlogbeat rotated by size into "
                                           f"{len(rotated)} files", certutil_alert("foxtrot"), seconds=60), "foxtrot")
    sh("Stop-Service winlogbeat")
    second.settle()
    second.account(f"{ROW} rotation", file_lines(PATTERN) - before)
    written()

    sh(f"Set-Location '{HOME}'; powershell -ExecutionPolicy Bypass -File .\\uninstall-service-winlogbeat.ps1", ok=False)
    gone = sh("if (Get-Service winlogbeat -ErrorAction SilentlyContinue) { 'present' } else { 'gone' }")
    check(f"C04 {ROW} removal", "gone" in gone, f"after uninstall-service-winlogbeat.ps1: {gone.strip()}")
    web.kill()
    remove_sysmon(f"C04 {ROW} Sysmon removal")
    second.healthy(f"C04 {ROW} engine after removal")


main(test)
