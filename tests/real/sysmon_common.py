"""Shared steps for the two Sysmon tests on Windows."""

import base64
import os
import subprocess
import sys
import zipfile

from harness import check, fetch, note, sh

VERSION = "15.31"  # the version winget lists with this hash
URL = "https://download.sysinternals.com/files/Sysmon.zip"
SHA256 = "7F9A33D68973834B02F0B37409AAF46F1D0B69E5F2EA3B1B5006B48B9DA8660C"
WATCH = r"C:\onesec-watch"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
# Sysmon logs little by default, so the usual event types are switched on.
CONFIG = r"""<Sysmon schemaversion="4.90">
  <HashAlgorithms>sha256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude"/>
    <NetworkConnect onmatch="exclude"/>
    <DnsQuery onmatch="exclude"/>
    <FileCreate onmatch="include"><TargetFilename condition="contains">onesec-watch</TargetFilename></FileCreate>
    <RegistryEvent onmatch="include"><TargetObject condition="contains">CurrentVersion\Run</TargetObject></RegistryEvent>
  </EventFiltering>
</Sysmon>
"""


def install_sysmon():
    os.makedirs("downloads", exist_ok=True)
    os.makedirs(WATCH, exist_ok=True)
    archive = fetch(URL, "downloads/Sysmon.zip", SHA256)
    zipfile.ZipFile(archive).extractall("downloads/sysmon")
    with open("downloads/sysmon-config.xml", "w") as f:
        f.write(CONFIG)
    # The licence is accepted only here, on a throwaway runner.
    out = sh(r".\downloads\sysmon\Sysmon64.exe -accepteula -i .\downloads\sysmon-config.xml", ok=False)
    state = sh("(Get-Service Sysmon64).Status", ok=False)
    check("C04 RUNTIME-03 install", "Running" in state, f"Sysmon64 -i: service {state.strip()}; {out.strip()[-200:]}")


def remove_sysmon(row):
    out = sh(r".\downloads\sysmon\Sysmon64.exe -u", ok=False)
    gone = sh("if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { 'present' } else { 'gone' }", ok=False)
    check(row, "gone" in gone, f"after Sysmon64 -u: {gone.strip()}; {out.strip()[-120:]}")


def local_web():
    """A small web server on this computer for certutil to read from."""
    os.makedirs("downloads/web", exist_ok=True)
    with open("downloads/web/file.txt", "w") as f:
        f.write("harmless\n")
    return subprocess.Popen([sys.executable, "-m", "http.server", "8123", "--bind", "127.0.0.1", "-d", "downloads/web"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def certutil(name):
    """A download with certutil, from this computer only."""
    sh(f"certutil -urlcache -split -f http://127.0.0.1:8123/file.txt {WATCH}\\{name}.txt | Out-Null; exit 0", ok=False)


def certutil_alert(name):
    return lambda a: (a["title"] == "System Program Used The Way Attackers Do" and f"{name}.txt" in a["description"]
                      and a.get("metadata", {}).get("runtime_event_source") == "collector:sysmon")


def run_key(name):
    """A Run entry that starts an encoded PowerShell command; removed again at once."""
    command = base64.b64encode("exit 0".encode("utf-16-le")).decode()
    key = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    sh(f"if (-not (Test-Path '{key}')) {{ New-Item -Path '{key}' -Force | Out-Null }}; "
       f"New-ItemProperty -Path '{key}' -Name {name} -Value 'powershell.exe -enc {command}' -Force | Out-Null; "
       f"Start-Sleep 1; Remove-ItemProperty -Path '{key}' -Name {name}")


def run_key_alert(name):
    # The entry is gone after a second. Either our own watch of the start entries
    # saw it, or only the record of Sysmon tells of it.
    titles = ("Suspicious Program Set To Start By Itself", "Malicious Persistence Mechanism Detected")
    return lambda a: a["title"] in titles and name in a["description"]


def ordinary():
    sh("Get-ChildItem C:\\Windows | Out-Null; git --version; ipconfig | Out-Null; Get-Process | Out-Null; "
       "Resolve-DnsName localhost | Out-Null", ok=False)


def written():
    out = sh(f"(Get-WinEvent -ListLog '{CHANNEL}').RecordCount", ok=False)
    note(f"Sysmon records in the Windows log: {out.strip()}")
