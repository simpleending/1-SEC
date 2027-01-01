"""RUNTIME-03: Sysmon events written as JSON lines by NXLog Community Edition."""

import glob
import hashlib
import os
import time
import zipfile

from harness import HOST, Engine, check, file_lines, main, note, run, sh
from sysmon_common import (CHANNEL, certutil, certutil_alert, install_sysmon, local_web, ordinary, remove_sysmon,
                           run_key, run_key_alert, written)

ROW = "RUNTIME-03 nxlog"
VERSION = "3.2.2329"
# nxlog.co no longer serves the installer at a fixed address. The Chocolatey
# package carries the same MSI, and its page publishes the MSI's SHA-256.
URL = f"https://community.chocolatey.org/api/v2/package/nxlog/{VERSION}"
MSI = "downloads/nxlog.msi"
SHA256 = "015D546D0B1A31CF10A6DD00D36F5E17503EAF45C164F73B6E578970C08DA082"
HOME = r"C:\Program Files\nxlog"
OUT = r"C:\nxlog-out\sysmon.json"
CONFIG = rf"""define ROOT {HOME}
Moduledir %ROOT%\modules
CacheDir %ROOT%\data
Pidfile %ROOT%\data\nxlog.pid
SpoolDir %ROOT%\data
LogFile %ROOT%\data\nxlog.log

<Extension json>
    Module  xm_json
</Extension>
<Extension fileop>
    Module  xm_fileop
</Extension>
<Input sysmon>
    Module  im_msvistalog
    <QueryXML>
        <QueryList><Query Id="0"><Select Path="{CHANNEL}">*</Select></Query></QueryList>
    </QueryXML>
</Input>
<Output file>
    Module  om_file
    File    "C:\\nxlog-out\\sysmon.json"
    Exec    to_json();
    <Schedule>
        Every   1 min
        Exec    file_cycle("C:\\nxlog-out\\sysmon.json", 20); reopen();
    </Schedule>
</Output>
<Route r>
    Path    sysmon => file
</Route>
"""


def install():
    os.makedirs("downloads", exist_ok=True)
    run("curl.exe", "-fsSL", "-o", "downloads/nxlog.nupkg", URL)
    with zipfile.ZipFile("downloads/nxlog.nupkg") as package_zip:
        data = package_zip.read(f"tools/nxlog-ce-{VERSION}.msi")
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256.lower():
        raise RuntimeError(f"the MSI in the package has sha256 {got}, expected {SHA256}")
    note(f"sha256 {got} of the MSI matches the pin")
    with open(MSI, "wb") as f:
        f.write(data)
    # msiexec needs a full path with backslashes.
    package = os.path.abspath(MSI)
    for attempt in range(3):  # the installer of Windows is sometimes still busy with its own updates
        code = sh(f"$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/i','{package}','/qn','/l*v','{package}.log'; \"msiexec $($p.ExitCode)\"")
        note(f"msiexec: {code.strip()}")
        if os.path.exists(HOME + r"\conf"):
            break
        with open(package + ".log", encoding="utf-16", errors="replace") as f:
            print("\n".join([line.rstrip() for line in f if "rror" in line or "value 3" in line][-15:]))
        time.sleep(20)
    sh(r"New-Item -ItemType Directory -Force C:\nxlog-out | Out-Null")
    with open(HOME + r"\conf\nxlog.conf", "w") as f:
        f.write(CONFIG)
    verified = sh(f"& '{HOME}\\nxlog.exe' -v -c '{HOME}\\conf\\nxlog.conf' 2>&1", ok=False)
    check(f"C04 {ROW} install", "OK" in verified, f"msiexec /i; nxlog -v says {verified.strip()[-160:]}")
    sh("Stop-Service nxlog -ErrorAction SilentlyContinue; Remove-Item C:\\nxlog-out\\* -Force -ErrorAction SilentlyContinue", ok=False)


def test():
    install_sysmon()
    install()
    web = local_web()
    engine = Engine([("sysmon", OUT)]).start()
    sh("Start-Service nxlog")
    engine.wait_open()
    time.sleep(5)

    engine.quiet(f"{ROW} quiet", 40, ordinary)
    certutil("alpha")
    first = engine.expect(f"{ROW} alert", "certutil -urlcache from this computer", certutil_alert("alpha"))
    if first:
        a = first[0]
        meta = a.get("metadata", {})
        check(f"{ROW} names", "certutil" in a["description"].lower() and meta.get("process_host", "").lower().startswith(HOST.lower()),
              f"host={meta.get('process_host')} text: {a['description'][:300]}")
    run_key("onesec-alpha")
    persisted = engine.expect(f"{ROW} run key alert", "Run entry with an encoded command", run_key_alert("onesec-alpha"))
    engine.observed(f"{ROW} report", "sysmon", first + [a for a in persisted if a["metadata"].get("runtime_event_source") != "runtime_start_watch"])

    time.sleep(75)  # past NXLog's one-minute rotation
    rotated = sorted(glob.glob(OUT + "*"))
    check(f"{ROW} rotated", len(rotated) > 1, f"files after file_cycle: {rotated}")
    certutil("bravo")
    engine.expect(f"{ROW} after rotation", "certutil after NXLog rotated its file", certutil_alert("bravo"))

    sh("Restart-Service nxlog")
    time.sleep(10)
    certutil("charlie")
    engine.expect(f"{ROW} after restart", "certutil after NXLog restarted", certutil_alert("charlie"))

    note(sh("Restart-Service Sysmon64 -ErrorAction SilentlyContinue; (Get-Service Sysmon64).Status", ok=False))
    time.sleep(5)
    certutil("delta")
    engine.expect(f"{ROW} after Sysmon restart", "certutil after the Sysmon service was restarted", certutil_alert("delta"))
    time.sleep(10)

    sh("Stop-Service nxlog")
    engine.settle()
    note("sample line: " + open(sorted(glob.glob(OUT + "*"))[-1], errors="replace").readline()[:900])
    engine.account(ROW, file_lines(OUT + "*"))
    written()

    sh(f"$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/x','{os.path.abspath(MSI)}','/qn'; \"msiexec $($p.ExitCode)\"", ok=False)
    gone = sh("if (Get-Service nxlog -ErrorAction SilentlyContinue) { 'present' } else { 'gone' }")
    check(f"C04 {ROW} removal", "gone" in gone, f"after msiexec /x: {gone.strip()}")
    web.kill()
    remove_sysmon(f"C04 {ROW} Sysmon removal")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
