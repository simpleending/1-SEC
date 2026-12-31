"""RUNTIME-03: Sysmon events written as JSON lines by NXLog Community Edition."""

import glob
import os
import time

from harness import HOST, Engine, check, fetch, file_lines, main, note, sh
from sysmon_common import (CHANNEL, certutil, certutil_alert, install_sysmon, local_web, ordinary, remove_sysmon,
                           run_key, run_key_alert, written)

ROW = "RUNTIME-03 nxlog"
VERSION = "3.2.2329"
URL = f"https://nxlog.co/system/files/products/files/348/nxlog-ce-{VERSION}.msi"
SHA256 = "ccc7947b74c39c4312aadf939c8abe8e47a33a07d5202dc6141141c1a73150bd"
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
    # msiexec needs a full path with backslashes.
    package = os.path.abspath(fetch(URL, "downloads/nxlog.msi", SHA256))
    with open(package, "rb") as f:
        head = f.read(16)
    note(f"{package}: {os.path.getsize(package)} bytes, begins {head.hex()}")
    code = sh(f"$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/i','{package}','/qn'; \"msiexec $($p.ExitCode)\"")
    note(f"msiexec: {code.strip()}")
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
    engine.observed(f"{ROW} report", "sysmon", first + persisted)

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

    sh(f"$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/x','{os.path.abspath('downloads/nxlog.msi')}','/qn'; \"msiexec $($p.ExitCode)\"", ok=False)
    gone = sh("if (Get-Service nxlog -ErrorAction SilentlyContinue) { 'present' } else { 'gone' }")
    check(f"C04 {ROW} removal", "gone" in gone, f"after msiexec /x: {gone.strip()}")
    web.kill()
    remove_sysmon(f"C04 {ROW} Sysmon removal")
    engine.healthy(f"C04 {ROW} engine after removal")


main(test)
