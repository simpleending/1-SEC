"""1sec isolate on a real Windows, with the real firewall and Task Scheduler.

Usage (elevated, on a CI runner): python isolate_windows.py 1sec.exe
It goes on in the background and writes isolate.log.

Two Windows containers play a management computer and a stranger.
"""
import faulthandler
import os
import pathlib
import re
import subprocess
import sys
import time

import firewall_windows as net
from isolate_common import GITHUB, HOME, KEPT, LOGS, STRANGER, cli, five_minutes, safety, settings, short_one
from lib import check, finish, folder, note, part, rc, sh, wait_for

NAME = "1SEC-ISOLATE"
LIST = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"


def rules():
    """All rules and settings of Windows Firewall, as the registry holds them, and whether our task is there."""
    file = HOME / "firewall.reg"
    sh("reg", "export", LIST, file, "/y")
    lines = [line for line in file.read_text("utf-16").splitlines() if NAME not in line]
    return "\n".join(lines) + f"\ntask there: {rc('schtasks', '/query', '/tn', NAME) == 0}"


def ours():
    return rc("netsh", "advfirewall", "firewall", "show", "rule", "name=" + NAME) == 0


def running():
    return "1sec.exe" in sh("tasklist", "/fi", "imagename eq 1sec.exe", ok=False).stdout.lower()


def line_of_the_runner():
    """Azure and the addresses that the runner talks to. Without them, GitHub
    cancels the job after two minutes, although the trial goes on and passes."""
    found = net.ps("(Get-DnsClientCache | Where-Object { $_.Type -eq 1 -and $_.Entry -match 'github|azure|windows.net|microsoft.com' }).Data; "
                   "(Get-NetTCPConnection -State Established | Where-Object { $_.RemotePort -eq 443 }).RemoteAddress").split()
    line = {a for a in found if re.fullmatch(r"[\d.]+", a)} - {KEPT, LOGS, STRANGER, GITHUB}
    note(f"kept for the runner: {sorted(line)}")
    return ["168.63.129.16", *sorted(line)][:60]


def main():
    with part("isolate Windows setup"):
        note(net.ps("(Get-CimInstance Win32_OperatingSystem).Caption") + "; " + net.profiles())
        for _ in range(12):  # the service of Docker does not always start with the computer
            if net.docker("version", ok=False).returncode == 0:
                break
            sh("sc.exe", "start", "docker", ok=False)
            time.sleep(10)
        net.docker("pull", "-q", net.IMAGE)
        for name in ("att", "friend"):
            net.docker("run", "-d", "--name", name, net.IMAGE, "ping", "-t", "127.0.0.1")
        host, friend = net.gateway_of("att"), net.address_of("friend")
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen([sys.executable, "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        net.ps("New-NetFirewallRule -DisplayName rt-8088 -Direction Inbound -Protocol TCP -LocalPort 8088 -Action Allow | Out-Null")
        line = line_of_the_runner()
        settings([KEPT, friend, host, *line])  # the rules also count inside a container, and there this computer is another one
        sh("netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable")

    with part("isolate Windows firewall off"):
        net.ps("Set-NetFirewallProfile -All -Enabled False")
        code, text = cli("--for", "1h", "--yes")
        check("isolate Windows refuses without the firewall", code == 1 and "Windows Firewall is off" in text and not ours(), f"exit {code}")
        net.ps("Set-NetFirewallProfile -All -Enabled True")
        comes = {"management comes in": lambda: net.reach("friend", host), "stranger comes in": lambda: net.reach("att", host)}
        before = wait_for(lambda: all(how() for how in comes.values()), 90)
        check("isolate Windows containers", before, f"both containers get a page from this computer: {before}")
        safety([["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + NAME]], 1500)
    try:
        with part("isolate Windows with end"):
            short_one("isolate Windows", comes, ["kept address", "log server, its port", "loopback", "its own address", "management comes in"], rules, ours)
        with part("isolate Windows by itself"):
            settings(line)
            five_minutes("isolate Windows 5m", comes, ["log server, its port", "loopback", "its own address"], rules, ours, running)
    finally:
        log = pathlib.Path(r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log")
        if log.exists():
            note("dropped on the way to port 8088: " + "; ".join([line for line in log.read_text("latin-1").splitlines() if " DROP " in line and " 8088 " in line][:6]))
        sh("netsh", "advfirewall", "firewall", "delete", "rule", "name=" + NAME, ok=False)
    finish()


def alone():
    """Without the network, the Windows runner cancels its step after some
    minutes. So the trial is a process of its own that the runner does not know."""
    env = {k: v for k, v in os.environ.items() if k != "RUNNER_TRACKING_ID"}
    with open("isolate.log", "wb") as log:
        subprocess.Popen([sys.executable, "-u", "-B", *sys.argv, "here"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=dict(env, PYTHONUTF8="1"),
                         creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)


if __name__ == "__main__":
    if "here" in sys.argv:
        faulthandler.dump_traceback_later(240, repeat=True)  # shows where it hangs, if it does
        main()
    else:
        alone()
