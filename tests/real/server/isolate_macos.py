"""1sec isolate on a real Mac, with the real pf and launchd.

Usage (as root, on a CI runner): isolate_macos.py ./1sec

The cable of firewall_macos.py brings in two other computers: a management
address and a stranger.
"""
import subprocess

import firewall_macos as net
from isolate_common import KEPT, cli, five_minutes, safety, settings, short_one
from lib import check, finish, folder, note, part, rc, sh, wait_for

ANCHOR, JOB = "com.apple/1sec_isolate", "system/dev.1-sec.isolate-end"


def rules():
    """The rules of the owner, whether pf is on, and whether our job is loaded."""
    text = sh("pfctl", "-sr").stdout + sh("pfctl", "-sn").stdout + sh("pfctl", "-v", "-s", "Anchors").stdout
    return "\n".join(line for line in text.splitlines() if "1sec_isolate" not in line) + "\n" + \
        " ".join(sh("pfctl", "-s", "info").stdout.split()[:2]) + f"\njob of launchd loaded: {job()}"


def ours():
    return "block drop" in sh("pfctl", "-a", ANCHOR, "-sr", ok=False).stdout


def job():
    return rc("launchctl", "print", JOB) == 0


def running():
    return rc("pgrep", "-x", "1sec") == 0


def main():
    with part("isolate macOS setup"):
        net.cable()
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen(["python3", "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        note(sh("sw_vers").stdout.replace("\n", " ") + sh("uname", "-m").stdout)
        note("pf: " + sh("pfctl", "-s", "info").stdout.split("\n")[0] + "; rules: " + sh("pfctl", "-sr").stdout)
        before = wait_for(lambda: net.reach(net.FRIEND) and net.reach(net.THERE), 30)
        check("isolate macOS cable", before, f"both other computers fetch a page from this one: {before}")
        safety([["/sbin/pfctl", "-a", ANCHOR, "-F", "rules"]], 1500)
    try:
        with part("isolate macOS with end"):
            settings([KEPT, net.FRIEND])
            # Coming in is looked at apart, because the two share a cable.
            short_one("isolate macOS", {"management comes in": lambda: net.reach(net.FRIEND)},
                      ["kept address", "log server, its port", "loopback", "its own address", "management comes in"], rules, ours)
        with part("isolate macOS stranger"):
            code, _ = cli("--for", "1h", "--yes")
            kept, stranger = net.reach(net.FRIEND), net.reach(net.THERE)
            check("isolate macOS coming in", code == 0 and kept and not stranger, f"management gets the page: {kept}, the stranger: {stranger}")
            code, _ = cli("end")
            check("isolate macOS coming in after", code == 0 and net.reach(net.THERE), f"exit {code}, the stranger gets the page again")
        with part("isolate macOS by itself"):
            settings([])
            five_minutes("isolate macOS 5m", {"stranger comes in": lambda: net.reach(net.THERE)}, ["log server, its port", "loopback", "its own address"], rules, ours, running)
    finally:
        sh("pfctl", "-a", ANCHOR, "-F", "rules", ok=False)
    finish()


if __name__ == "__main__":
    main()
