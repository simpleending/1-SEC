"""Blocks of a whole IPv4 range in the real macOS packet filter.

Usage (as root, on a CI runner): ranges_macos.py ./1sec

The other computer at the end of the cable of firewall_macos.py sends from
addresses in and beside the ranges.
"""
import json
import subprocess
import time
from pathlib import Path

import firewall_macos as net
from lib import Engine, check, finish, folder, new_key, note, part, sh, wait_for
from range_common import INSIDE, OUTSIDE, guess, refusals, settings

KEY = new_key()
ALL = INSIDE + OUTSIDE


def served(addresses):
    got = {a: net.reach(a) for a in addresses}
    return [a for a, ok in got.items() if ok], [a for a, ok in got.items() if not ok]


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def said(done):
    text = " ".join((done.stdout + done.stderr).split())
    note(text)
    return done.returncode, text


def main():
    with part("range macOS setup"):
        net.cable()
        sh("route", "-n", "add", "-net", "192.0.0.0/22", net.THERE)
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen(["python3", "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        conf = Path("/etc/pf.conf")
        conf.write_text(conf.read_text() + net.PF_RULE)
        sh("pfctl", "-f", "/etc/pf.conf")
        sh("pfctl", "-E", ok=False)
        before = wait_for(lambda: served(ALL)[0] == list(ALL), 60)
        check("range macOS before", before, f"with pf on, {len(ALL)} addresses fetch the page over the cable: {before}")

    with part("range macOS refusals"):
        engine = engine_for("refusals")
        refusals(engine, net.table, [("203.0.113.0/24", "an address of this computer"), ("203.0.113.128/25", "router is not known")])

    with part("range macOS by hand"):
        engine = engine_for("hand")
        code, text = said(engine.cli("enforce", "block", "192.0.2.0/24", "--for", "1h", ok=False))
        check("range macOS rule", code == 0 and "(256 addresses)" in text and "could not be read" not in text and net.table() == ["192.0.2.0/24"],
              f"exit {code}, pfctl -T show: {net.table()}")
        open_, shut = served(ALL)
        check("range macOS traffic", shut == list(INSIDE) and open_ == list(OUTSIDE) and net.reach(net.THERE), f"no page for {shut}, pages for {open_}")
        engine.kill9()
        engine.start()
        check("range macOS restart", net.table() == ["192.0.2.0/24"] and not served(INSIDE)[0], f"after kill -9 and a new start: {net.table()}")
        code, text = said(engine.cli("enforce", "undo", "192.0.2.0/24", ok=False))
        check("range macOS undo", code == 0 and not net.table() and served(ALL)[0] == list(ALL), f"undo after the restart: exit {code}, table {net.table()}")
        code, text = said(engine.cli("enforce", "block", "192.0.2.4/30", ok=False))
        open_, shut = served(ALL)
        undo, text = said(engine.cli("enforce", "undo", "192.0.2.7", ok=False))
        check("range macOS /30", code == 0 and shut == ["192.0.2.7"] and undo == 0 and "192.0.2.4/30" in text and not net.table(),
              f"no page for {shut}; undo of one address ends the range: exit {undo}, table {net.table()}")

    with part("range macOS ends by itself"):
        engine = engine_for("expiry")
        code, _ = said(engine.cli("enforce", "block", "192.0.2.0/24", "--for", "1m", ok=False))
        placed, began = net.table(), time.monotonic()
        engine.kill9()
        engine.start()
        gone = wait_for(lambda: not net.table(), 90)
        check("range macOS expiry", code == 0 and placed == ["192.0.2.0/24"] and gone and served(ALL)[0] == list(ALL),
              f"1m block, engine killed and restarted: gone after {time.monotonic() - began:.0f} s")

    with part("range macOS by a policy"):
        engine = engine_for("policy", widen=3)
        for n, address in enumerate(INSIDE[:3]):
            guess(KEY, address)
            wait_for(lambda: len(net.table()) >= n + 1, 30)
        check("range macOS widened", sorted(net.table()) == sorted([*INSIDE[:2], "192.0.2.0/24"]), f"after three attackers: {net.table()}")
        open_, shut = served(ALL)
        check("range macOS widened traffic", shut == list(INSIDE) and open_ == list(OUTSIDE), f"no page for {shut}, pages for {open_}")
        record = [r for r in engine.history() if r["target"] == "192.0.2.0/24"]
        check("range macOS record", record and record[0].get("effect") == "rule_present", json.dumps(record)[:300])
        code, _ = said(engine.cli("enforce", "undo", "192.0.2.0/24", ok=False))
        check("range macOS undo leaves attackers", code == 0 and sorted(net.table()) == sorted(INSIDE[:2]) and served(INSIDE)[1] == list(INSIDE[:2]),
              f"exit {code}, table {net.table()}")

    finish()


if __name__ == "__main__":
    main()
