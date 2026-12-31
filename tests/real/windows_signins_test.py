"""COLLECT-windows_signins: the real Windows Security log."""

import collections
import os
import secrets
import socket
import time

from harness import HOST, Engine, check, main, note, sh

ROW = "COLLECT-windows_signins"
USER = "onesectest"
# For a user that exists only on this runner. "net user" asks a question above 14 characters.
PASSWORD = "Aa1!" + secrets.token_hex(5)


def address():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("192.0.2.1", 9))  # no packet is sent
    return s.getsockname()[0]


def sign_in(ip, user, password):
    """One network sign-in over SMB with the given password."""
    return sh(f"net use \\\\{ip}\\IPC$ /user:{user} '{password}' 2>&1 | Out-String; "
              f"net use \\\\{ip}\\IPC$ /delete /y 2>&1 | Out-Null; exit 0", ok=False)


def logged(since):
    """How many sign-in records Windows itself wrote since a time."""
    out = sh("$e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=[datetime]'"
             + since + "'} -ErrorAction SilentlyContinue; @($e).Count")
    return int(out.strip().split()[-1])


def now():
    return sh("(Get-Date).ToString('o')").strip().split()[-1]


def alert(title, text):
    return lambda a: a["title"] == title and text in a["description"]


def test():
    note(sh("[Environment]::OSVersion.VersionString; auditpol /get /subcategory:Logon"))
    sh("auditpol /set /subcategory:'Logon' /success:enable /failure:enable | Out-Null")
    sh(f"net user {USER} '{PASSWORD}' /add | Out-Null")
    ip = address()
    note(f"signing in over the network to {ip}")

    engine = Engine([("windows_signins", None)]).start()
    engine.wait_open()
    start = now()

    def ordinary():
        sign_in(ip, USER, PASSWORD)
        sh("Get-Service EventLog | Out-Null", ok=False)

    engine.quiet(f"{ROW} quiet", 45, ordinary)

    for attempt in range(14):
        # A new guess each time: Windows' own SMB client may not resend one it saw fail.
        said = sign_in(ip if attempt % 2 else socket.gethostname(), "onesec-intruder", f"wrong-{secrets.token_hex(3)}")
        if attempt < 3:
            note("net use said: " + " ".join(said.split())[:200])
    note(sh("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -ErrorAction SilentlyContinue | "
            "Group-Object { $_.Properties[5].Value + ' from ' + $_.Properties[19].Value + ' type ' + $_.Properties[10].Value } | "
            "ForEach-Object { \"$($_.Count) $($_.Name)\" }", ok=False))
    first = engine.expect(f"{ROW} alert", "failed network sign-ins", alert("Brute Force Attack Detected", ip))
    if first:
        check(f"{ROW} names", ip in first[0]["description"], first[0]["description"])
    engine.settle()
    written, read = logged(start), engine.lines()
    check(f"{ROW} lines", written > 0 and read == written, f"Windows logged {written} sign-in records, the engine read {read}")
    unread = engine.rows()[0].get("unconfirmed_lines") or 0
    check(f"{ROW} unread", read > 0 and unread == 0, f"{unread} records not understood")

    # The Windows form of rotation: the log is cleared while the engine reads it.
    sh("wevtutil cl Security")
    time.sleep(3)
    start, before = now(), engine.lines()
    other = socket.gethostbyname_ex(socket.gethostname())[2]
    note(f"addresses: {other}")
    for _ in range(12):
        sign_in(ip, "onesec-after-clear", "wrong-password")
    engine.settle()
    written, read = logged(start), engine.lines() - before
    check(f"{ROW} after clear", written > 0 and read >= written,
          f"after wevtutil cl Security Windows logged {written} records, the engine read {read}")

    note(sh("Restart-Service EventLog -Force -ErrorAction SilentlyContinue; Get-Service EventLog | Format-List Status | Out-String", ok=False))
    time.sleep(8)
    start, before = now(), engine.lines()
    for _ in range(6):
        sign_in(ip, "onesec-after-restart", "wrong-password")
    engine.settle()
    written, read = logged(start), engine.lines() - before
    check(f"{ROW} after restart", written > 0 and read >= written,
          f"after Restart-Service EventLog Windows logged {written} records, the engine read {read}")
    note("alerts: " + str(collections.Counter(f"{a['severity']} {a['title']}" for a in engine.alerts())))
    row = engine.rows()[0]
    note(f"reader at the end: {row['reader_state']}/{row['reason']}")
    sh(f"net user {USER} /delete | Out-Null", ok=False)


main(test)
