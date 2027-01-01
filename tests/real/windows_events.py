"""windows_events: the real event logs of Windows, on a throwaway runner.

This switches auditing on and makes a service, a task and a user, so never run
it on a computer that somebody uses.
"""

import base64
import json
import os
import secrets
import sys
import time

from harness import Engine, check, main, note, sh

ROW = "COLLECT-windows_events"
NAME = "onesec" + secrets.token_hex(3)
GROUPS = ["signins", "powershell", "processes", "services", "tasks", "logs", "accounts", "kerberos", "directory",
          "defender", "remote_desktop", "sysmon", "shares"]
# Sign-ins, process starts, scheduled tasks, user accounts, groups, file shares.
AUDITING = ["0CCE9215", "0CCE922B", "0CCE9227", "0CCE9235", "0CCE9237", "0CCE9244"]


def auditing(on):
    state = "enable" if on else "disable"
    for part in AUDITING:
        sh(f"auditpol /set /subcategory:'{{{part}-69AE-11D9-BED3-505054503030}}' /success:{state} | Out-Null")


def prepare():
    auditing(True)
    sh(r"""
$p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $p -Force | Out-Null
Set-ItemProperty $p -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $p -Force | Out-Null
Set-ItemProperty $p -Name EnableScriptBlockLogging -Value 1 -Type DWord
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
""")


def alert(title, text=""):
    return lambda a: a["title"] == title and text.lower() in a["description"].lower()


def logs(engine):
    return {log["log"]: log for log in engine.status()["windows_logs"]["logs"]}


def once(engine, row, what, match):
    """One action raises one alert, although several logs report it."""
    found = engine.expect(row, what, match)
    time.sleep(8)
    found = engine.wait_alert(match, 1)
    check(row + " once", len(found) == 1, f"{len(found)} alerts for one action")
    return found


def ordinary():
    sh("Get-Service | Out-Null; Get-Date | Out-Null; gpupdate /target:computer 2>&1 | Out-Null; "
       "schtasks /query | Out-Null; winget --version 2>$null; choco --version 2>$null; "
       "Get-MpComputerStatus -ErrorAction SilentlyContinue | Out-Null; whoami | Out-Null", ok=False)


def defender():
    """The EICAR text is the agreed harmless test for virus scanners."""
    state = sh("$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; \"$($s.AntivirusEnabled) $($s.RealTimeProtectionEnabled)\"", ok=False).strip()
    note(f"Defender on, scans in real time: {state}")
    # In two parts, so that this script is not itself taken for the test file.
    text = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    path = os.path.join(os.environ["RUNNER_TEMP"], NAME + ".com")
    try:
        with open(path, "w", encoding="ascii") as f:
            f.write(text)
    except OSError as err:
        note(f"writing the test file: {err}")
    sh(f"& \"$env:ProgramFiles\\Windows Defender\\MpCmdRun.exe\" -Scan -ScanType 3 -File '{path}' | Out-String", ok=False)
    time.sleep(5)
    found = sh("@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117} "
               "-ErrorAction SilentlyContinue).Count", ok=False).strip().split()
    return bool(found) and found[-1].isdigit() and int(found[-1]) > 0


def test():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("This test changes the settings of Windows. It runs only on a GitHub runner.")
    prepare()
    settings = ("windows_events", None, {"groups": GROUPS})
    engine = Engine([settings]).start()
    time.sleep(3)
    state = engine.status()["windows_logs"]
    note("windows_logs: " + json.dumps(state))
    for log in ("Security", "System", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational"):
        check(f"{ROW} reads {log}", logs(engine)[log]["state"] == "reading", logs(engine)[log])
    # The logs of these images were cleared once. Their numbers go on, so nothing is missing.
    gaps = {name: log["last_gap"] for name, log in logs(engine).items() if log.get("gaps")}
    check(f"{ROW} no gap at the start", not gaps, gaps)
    check(f"{ROW} no sysmon", logs(engine)["Microsoft-Windows-Sysmon/Operational"]["state"] == "not_installed", "Sysmon is not on this runner")
    check(f"{ROW} auditing", state["auditing_known"] and not {"signins", "processes", "tasks", "accounts", "shares"} & set(state["not_audited"]), state["not_audited"])

    before = {a["id"] for a in engine.alerts()}
    deadline = time.time() + 90
    while time.time() < deadline:
        ordinary()
        time.sleep(5)
    time.sleep(10)
    new = [a for a in engine.alerts() if a["id"] not in before]
    serious = [a for a in new if a["severity"] in ("HIGH", "CRITICAL")]
    check(f"{ROW} quiet", not serious, f"{len(new)} alerts, serious: {[(a['title'], a['description'][:200]) for a in serious]}")

    # A service and a task that start a file which does not exist. Neither is started.
    # "sc.exe create" raises an alert of its own, which would cover the record.
    sh(f"New-Service -Name {NAME} -BinaryPathName 'C:\\Users\\Public\\{NAME}.exe' -StartupType Manual | Out-Null")
    service = once(engine, f"{ROW} service", "a new service", alert("New Windows Service", NAME))
    sh(f"sc.exe delete {NAME} | Out-Null")
    # Made through COM, so no command line explains it.
    sh(f"""
$s = New-Object -ComObject Schedule.Service; $s.Connect(); $t = $s.NewTask(0)
$a = $t.Actions.Create(0); $a.Path = 'C:\\Users\\Public\\{NAME}.exe'
$s.GetFolder('\\').RegisterTaskDefinition('{NAME}', $t, 6, $null, $null, 3) | Out-Null""")
    once(engine, f"{ROW} task", "a new task", alert("New Scheduled Task", NAME))
    sh(f"schtasks /delete /tn {NAME} /f | Out-Null")

    password = "Aa1!" + secrets.token_hex(5)
    sh(f"net user {NAME} '{password}' /add | Out-Null; net localgroup Administrators {NAME} /add | Out-Null")
    once(engine, f"{ROW} administrator", "a new administrator",
         lambda a: NAME in a["description"] and a["module"] == "identity_monitor" and a["severity"] in ("HIGH", "CRITICAL"))
    sh(f"net user {NAME} /delete | Out-Null")

    encoded = base64.b64encode('Write-Output "only a test"'.encode("utf-16-le")).decode()
    sh(f"powershell -NoProfile -EncodedCommand {encoded}")
    engine.expect(f"{ROW} encoded", "an encoded command", alert("Encoded PowerShell Command Detected"))

    sh(f"New-EventLog -LogName {NAME} -Source {NAME}; Write-EventLog -LogName {NAME} -Source {NAME} -EventId 1 -Message x; [Diagnostics.EventLog]::new('{NAME}').Clear()")
    engine.expect(f"{ROW} test log", "an erased log", alert("Windows Log Erased", NAME))
    sh(f"Remove-EventLog -LogName {NAME}", ok=False)

    sh("auditpol /set /subcategory:'{0CCE9244-69AE-11D9-BED3-505054503030}' /success:disable | Out-Null")
    engine.expect(f"{ROW} auditing off", "less auditing", alert("Windows Records Less Than Before", "file shares"))

    if defender():
        engine.expect(f"{ROW} defender", "a find of Defender", alert("Rule Match From Another Security Tool", "EICAR"))
    else:
        note("NOT TESTED: Defender on this runner did not look at the test file")

    sh("wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:false")
    once(engine, f"{ROW} log off", "a log that was turned off", alert("Protection Changed", "TaskScheduler/Operational was turned off"))
    state = logs(engine)["Microsoft-Windows-TaskScheduler/Operational"]["state"]
    check(f"{ROW} log off state", state == "turned_off", state)

    # What happens while the engine is stopped is read at the next start.
    engine.stop()
    later = NAME + "b"
    sh(f"New-Service -Name {later} -BinaryPathName 'C:\\Users\\Public\\{later}.exe' -StartupType Manual | Out-Null; sc.exe delete {later} | Out-Null")
    engine.start()
    once(engine, f"{ROW} after a stop", "the service made meanwhile", alert("New Windows Service", later))
    old = [a for a in engine.alerts() if alert("New Windows Service", NAME + '"')(a)]
    check(f"{ROW} no repeats", len(old) <= len(service), f"{len(old)} alerts for the first service after the restart")
    gaps = {name: log["last_gap"] for name, log in logs(engine).items() if log.get("gaps")}
    check(f"{ROW} no gap after a stop", not gaps, gaps)

    # An erased log is a gap when the engine could not read it first.
    engine.stop()
    sh("wevtutil cl Security")
    sh("whoami | Out-Null")
    engine.start()
    engine.expect(f"{ROW} security log", "the erased Security log", alert("Windows Log Erased", "Security"))
    note("Security after the erase: " + json.dumps(logs(engine)["Security"]))
    check(f"{ROW} marked", all(a.get("observation_only") for a in engine.alerts() if a["module"] == "runtime_watcher"), "no alert may start a response here")
    for log in logs(engine).values():
        check(f"{ROW} unread {log['log']}", not log.get("unreadable"), f"{log.get('unreadable', 0)} records not understood")
    note(engine.cli("status"))


main(test)
