"""Blocks of an IPv4 range in the real Windows Firewall.

Usage (elevated, on a CI runner): python ranges_windows.py 1sec.exe

Windows containers on a network with public test addresses play the others. The
address of this computer and its router are not in the blocked ranges, so 1-SEC
allows them.
"""
import subprocess
import sys
import time

import firewall_windows as net
from lib import Engine, check, finish, folder, new_key, note, part, rc, sh, wait_for
from range_common import refusals, settings

KEY = new_key()
HOST = "192.0.2.1"
# The blocked range is 192.0.2.128/25: the ends of it and the addresses beside them.
INSIDE, OUTSIDE = ("192.0.2.128", "192.0.2.200"), ("192.0.2.20", "192.0.2.127")
ALL = INSIDE + OUTSIDE
RANGE, NAME = "192.0.2.128/25", "1SEC-Block-192-0-2-128_25"


def box(address):
    return "rt-" + address.rsplit(".")[-1]


def served(addresses):
    got = {a: net.reach(box(a), HOST) for a in addresses}
    return [a for a, ok in got.items() if ok], [a for a, ok in got.items() if not ok]


def rule(name=NAME):
    return rc("netsh", "advfirewall", "firewall", "show", "rule", f"name={name}") == 0


def rules():
    return net.ps("(Get-NetFirewallRule -DisplayName '1SEC-Block-*' -ErrorAction SilentlyContinue).DisplayName").split()


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def said(done):
    text = " ".join((done.stdout + done.stderr).split())
    note(text)
    return done.returncode, text


def main():
    with part("range Windows setup"):
        for _ in range(12):  # the service of Docker does not always start with the computer
            if net.docker("version", ok=False).returncode == 0:
                break
            sh("sc.exe", "start", "docker", ok=False)
            time.sleep(10)
        net.docker("pull", "-q", net.IMAGE)
        net.docker("network", "create", "-d", "nat", "--subnet", "192.0.2.0/24", "--gateway", HOST, "rtnet")
        for address in ALL:
            net.docker("run", "-d", "--name", box(address), "--network", "rtnet", "--ip", address, net.IMAGE, "ping", "-t", "127.0.0.1")
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen([sys.executable, "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        net.ps("Set-NetFirewallProfile -All -Enabled True")
        net.ps("New-NetFirewallRule -DisplayName rt-8088 -Direction Inbound -Protocol TCP -LocalPort 8088 -Action Allow | Out-Null")
        before = wait_for(lambda: served(ALL)[0] == list(ALL), 90)
        check("range Windows before", before, f"with the firewall on, containers with {ALL} get the page: {before}")

    with part("range Windows refusals"):
        engine = engine_for("refusals")
        refusals(engine, rules, [("192.0.2.0/24", "an address of this computer")])

    with part("range Windows by hand"):
        engine = engine_for("hand")
        code, text = said(engine.cli("enforce", "block", RANGE, "--for", "1h", ok=False))
        note(net.ps(f"(Get-NetFirewallRule -DisplayName {NAME} | Get-NetFirewallAddressFilter).RemoteAddress"))
        check("range Windows rule", code == 0 and "(128 addresses)" in text and "could not be read" not in text and rules() == [NAME], f"exit {code}, rules {rules()}")
        open_, shut = served(ALL)
        check("range Windows traffic", shut == list(INSIDE) and open_ == list(OUTSIDE), f"no page for {shut}, pages for {open_}")
        engine.kill9()
        engine.start()
        check("range Windows restart", rules() == [NAME] and not served(INSIDE)[0], f"after the engine was killed and started: {rules()}")
        code, text = said(engine.cli("enforce", "undo", RANGE, ok=False))
        check("range Windows undo", code == 0 and not rules() and served(ALL)[0] == list(ALL), f"undo after the restart: exit {code}, rules {rules()}")

    with part("range Windows ends by itself"):
        engine = engine_for("expiry")
        code, _ = said(engine.cli("enforce", "block", RANGE, "--for", "1m", ok=False))
        placed, began = rule(), time.monotonic()
        engine.kill9()
        engine.start()
        gone = wait_for(lambda: not rule(), 90)
        check("range Windows expiry", code == 0 and placed and gone and served(ALL)[0] == list(ALL),
              f"1m block, engine killed and restarted: gone after {time.monotonic() - began:.0f} s")

    finish()


if __name__ == "__main__":
    main()
