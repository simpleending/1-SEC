"""COLLECT-sqlserver: refused and accepted sign-ins at a real SQL Server Express,
read from the Application log of a throwaway Windows computer.

The truth is the log itself, read with Get-WinEvent. Everything is a dry run.
"""

import glob
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time

from harness import Engine, check, fetch, main, note, sh

ROW = "COLLECT-sqlserver"
URL = "https://download.microsoft.com/download/3/8/d/38de7036-2433-4207-8eae-06e247e17b25/SQLEXPR_x64_ENU.exe"
SHA256 = "2e61c8bbde6021f9026c54ad9db4bbb1227e68761d4c00a6a50a2c70fe7afe05"
PASSWORD = "Aa1" + secrets.token_hex(12)
GUESSES = 12  # the documented max_failures_per_minute is 10


def data_folder(folder):
    """On one runner the setup could not start the server (0x851A0019). A disk with
    physical sectors above 4096 bytes is a possible cause, and runners differ. So the data
    goes on a disk in a file of the old format, which has small sectors on every runner."""
    subprocess.run(["fsutil", "fsinfo", "sectorinfo", "C:"], timeout=60)
    script = os.path.join(folder, "disk.txt")
    with open(script, "w") as f:
        f.write(f"""create vdisk file="{os.path.join(folder, 'data.vhd')}" maximum=4096 type=expandable
attach vdisk
create partition primary
format fs=ntfs quick unit=64k
assign letter=S
""")
    subprocess.run(["diskpart", "/s", script], check=True, timeout=300)
    return "S:\\sql"


def reason():
    """The end of the two logs that say why a setup failed."""
    found = glob.glob(r"C:\Program Files\Microsoft SQL Server\*\Setup Bootstrap\Log\Summary.txt") + glob.glob(r"S:\sql\**\ERRORLOG", recursive=True)
    for path in found:
        with open(path, "rb") as f:
            data = f.read()
        note(path + "\n" + data.decode("utf-16" if data[:2] == b"\xff\xfe" else "utf-8", "replace").replace(PASSWORD, "...")[-2500:])


def install():
    folder = tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])
    package = fetch(URL, os.path.join(folder, "sql.exe"), SHA256)
    subprocess.run([package, "/q", "/x:" + os.path.join(folder, "media")], check=True, timeout=600)
    done = subprocess.run([os.path.join(folder, "media", "setup.exe"), "/Q", "/IACCEPTSQLSERVERLICENSETERMS", "/ACTION=Install", "/FEATURES=SQLEngine",
                           "/INSTANCENAME=MSSQLSERVER", "/SECURITYMODE=SQL", "/SAPWD=" + PASSWORD, "/TCPENABLED=1", "/UPDATEENABLED=0",
                           r"/SQLSYSADMINACCOUNTS=BUILTIN\Administrators", "/INSTALLSQLDATADIR=" + data_folder(folder)], timeout=1500)
    note(f"setup of SQL Server ended with {done.returncode}")
    if done.returncode not in (0, 3010):
        reason()
        raise RuntimeError("SQL Server was not installed")


def sign_in(user, password, command="SELECT 1", server=None):
    """True when the server let the person in, False when it refused."""
    text = (f"$ErrorActionPreference = 'Stop'; $c = $null\ntry {{ $c = New-Object System.Data.SqlClient.SqlConnection 'Server=tcp:{server or ADDRESS},1433;User ID={user};Password={password};Pooling=false;Connect Timeout=20'\n"
            "$c.Open(); $q = $c.CreateCommand(); $q.CommandText = '" + command.replace("'", "''") + "'; [void]$q.ExecuteNonQuery(); 'in' }\n"
            "catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; 'error ' + $e.Number + ' ' + $e.Message } finally { if ($c) { $c.Close() } }")
    for _ in range(3):
        done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", text], capture_output=True, text=True, timeout=120)
        said = done.stdout.strip()
        if said == "in":
            return True
        if said.startswith("error 18456"):
            return False
        # Once PowerShell could not even make the connection object. That is no answer of the server.
        note(f"no clear answer: {(said + ' ' + done.stderr.strip())[:600]}".replace(PASSWORD, "..."))
        time.sleep(5)
    raise RuntimeError(f"no clear answer from SQL Server: {said[:400]}")


def written(*ids):
    """What the log itself holds: number and texts of each record."""
    text = sh("@(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MSSQLSERVER'; Id=" + ",".join(map(str, ids)) +
              "} -ErrorAction SilentlyContinue | ForEach-Object { @{id=$_.Id; values=@($_.Properties | ForEach-Object { [string]$_.Value })} }) | ConvertTo-Json -Depth 4 -Compress", ok=False)
    found = json.loads(text) if text.strip() else []
    return found if isinstance(found, list) else [found]


def log(engine):
    return next(row for row in engine.status()["windows_logs"]["logs"] if row["log"] == "Application")


def reached(engine, number, seconds=60):
    deadline = time.time() + seconds
    while log(engine)["events"] < number and time.time() < deadline:
        time.sleep(1)
    time.sleep(3)
    return log(engine)["events"]


def about(engine, text):
    return [a for a in engine.alerts() if text in json.dumps(a)]


def test():
    global ADDRESS
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("This test installs SQL Server. It runs only on a GitHub runner.")
    ADDRESS = sh("(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress").strip()
    install()
    # "Both failed and successful logins" in the properties of the server.
    sign_in("sa", PASSWORD, r"EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'AuditLevel', REG_DWORD, 3")
    sign_in("sa", PASSWORD, f"CREATE LOGIN app WITH PASSWORD = '{PASSWORD}'")
    sh("Restart-Service MSSQLSERVER -Force")
    time.sleep(5)

    engine = Engine([("windows_events", None, {"groups": ["sqlserver"]})]).start()
    time.sleep(5)
    check(f"{ROW} reads", log(engine)["state"] == "reading", log(engine))
    answers = [sign_in("app", p) for p in ("wrong", PASSWORD, PASSWORD)]
    events = reached(engine, 3)
    records = written(18454, 18456)
    check(f"{ROW} a person", answers == [False, True, True] and len(records) == 3 and events == 3,
          f"one wrong and two right passwords: {answers}, {len(records)} records, {events} events; a record holds {records[:1]}")
    loud = [a["title"] for a in engine.alerts() if a["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
    check(f"{ROW} ordinary day", not loud, f"alerts after one typing mistake: {loud}")

    answers = [sign_in("sa", f"wrong-{i}") for i in range(GUESSES)]
    events = reached(engine, 3 + GUESSES)
    records = [r for r in written(18456) if r["values"][0] == "sa"]
    check(f"{ROW} guesses", not any(answers) and len(records) == GUESSES and events == 3 + GUESSES,
          f"{GUESSES} wrong passwords for sa: {len(records)} records, {events - 3} events")
    found = engine.expect(f"{ROW} alert", "guessed passwords", lambda a: "Brute Force" in a["title"] and ADDRESS in json.dumps(a) and "sa" in json.dumps(a))
    check(f"{ROW} marked", found and all(a.get("observation_only") for a in found), "no alert may start a response here")

    time.sleep(35)  # the place is saved a little behind, so that a crash loses nothing
    engine.stop()
    for i in range(3):
        sign_in("sa", f"later-{i}")
    engine.start()
    events = reached(engine, 3)
    check(f"{ROW} after a stop", events == 3, f"3 wrong passwords while the engine was stopped, {events} events")
    check(f"{ROW} tidy", not log(engine).get("unreadable") and not log(engine)["gaps"], log(engine))
    engine.stop()


if __name__ == "__main__":
    main(test)
