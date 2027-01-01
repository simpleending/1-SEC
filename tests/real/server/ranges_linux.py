"""Blocks of a whole IPv4 range with iptables, against real traffic.

Usage (as root, on a CI runner): ranges_linux.py ./1sec

The other computer of firewall_linux.py gets addresses in and beside the
ranges. It fetches pages from this computer and from a Docker container on it.
"""
import json
import time

import firewall_linux as net
from lib import Engine, check, finish, new_key, note, part, sh, wait_for
from range_common import INSIDE, OUTSIDE, guess, refusals, settings

KEY = new_key()
ALL = INSIDE + OUTSIDE


def pages(source):
    """Which pages the other computer gets with this source address."""
    return [sh("ip", "netns", "exec", "att", "curl", "-s", "-f", "-o", "/dev/null", "-m", "3", "--interface", source,
               f"http://203.0.113.1:{port}/", ok=False).returncode == 0 for port in (8088, 8089)]


def served(addresses):
    got = {a: pages(a) for a in addresses}
    return [a for a, both in got.items() if all(both)], [a for a, both in got.items() if not any(both)]


def rules():
    return [line for line in sh("iptables-save").stdout.splitlines() if line.startswith("-A") and "192." in line]


def drops(*targets):
    return sorted(f"-A {chain} -s {t if '/' in t else t + '/32'} -j DROP" for t in targets for chain in ("INPUT", "FORWARD"))


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def said(done):
    text = " ".join((done.stdout + done.stderr).split())
    note(text)
    return done.returncode, text


def main():
    with part("range setup"):
        net.network()
        net.servers()
        for address in ALL:
            sh("ip", "netns", "exec", "att", "ip", "addr", "add", address + "/32", "dev", "n-att")
        sh("ip", "route", "add", "192.0.0.0/22", "via", "203.0.113.2")
        before = wait_for(lambda: served(ALL)[0] == list(ALL), 30)
        check("range before", before, f"{len(ALL)} addresses get the page of the computer and of the container: {before}")

    with part("range refusals"):
        engine = engine_for("refusals")
        router = sh("ip", "-4", "route", "show", "default").stdout.split()[2]
        near = router.rsplit(".", 1)[0] + ".0/24"
        refusals(engine, rules, [("203.0.113.0/24", "an address of this computer"), (near, "")])
        engine.stop()
        engine = engine_for("dry", dry_run=True)
        code, text = said(engine.cli("enforce", "block", "192.0.2.0/24", ok=False))
        check("range dry_run", code == 0 and "Nothing is blocked" in text and not rules() and served(ALL)[0] == list(ALL), f"exit {code}, rules {rules()}")

    with part("range by hand"):
        engine = engine_for("hand")
        code, text = said(engine.cli("enforce", "block", "192.0.2.0/24", "--for", "1h", ok=False))
        check("range rule", code == 0 and "(256 addresses)" in text and "could not be read" not in text and sorted(rules()) == drops("192.0.2.0/24"),
              f"exit {code}, iptables-save: {rules()}")
        open_, shut = served(ALL)
        check("range traffic", shut == list(INSIDE) and open_ == list(OUTSIDE), f"blocked 192.0.2.0/24: no page for {shut}, pages for {open_}")
        friend = net.reach("friend", "http://198.51.100.1:8088/")
        check("range others", friend, f"another computer still gets the page: {friend}")
        listed = sh("curl", "-s", "-f", "-H", "Authorization: Bearer " + KEY, "http://127.0.0.1:1780/api/v1/blocks.txt").stdout.split()
        check("range list", listed == ["192.0.2.0/24"], f"blocks.txt: {listed}")
        code, text = said(engine.cli("enforce", "block", "192.0.2.0/24", "--for", "2h", ok=False))
        check("range twice", code == 0 and sorted(rules()) == drops("192.0.2.0/24"), f"the same block again adds no rule: {rules()}")
        engine.kill9()
        engine.start()
        check("range restart", sorted(rules()) == drops("192.0.2.0/24") and served(INSIDE)[1] == list(INSIDE), "after kill -9 and a new start the block is there")
        code, text = said(engine.cli("enforce", "undo", "192.0.2.0/24", ok=False))
        check("range undo", code == 0 and not rules() and served(ALL)[0] == list(ALL), f"undo after the restart: exit {code}, rules {rules()}")

    with part("range sizes"):
        engine = engine_for("sizes")
        for target, held in (("192.0.0.0/16", list(ALL)), ("192.0.2.4/30", ["192.0.2.7"]), ("192.0.2.128/25", ["192.0.2.254"])):
            code, _ = said(engine.cli("enforce", "block", target, ok=False))
            open_, shut = served(ALL)
            one = held[0]  # undo with one address ends the whole range
            undo, text = said(engine.cli("enforce", "undo", one, ok=False))
            check(f"range {target}", code == 0 and shut == held and undo == 0 and target in text and not rules() and served(ALL)[0] == list(ALL),
                  f"no page for {shut}; undo {one}: exit {undo}, rules {rules()}")

    with part("range ends by itself"):
        engine = engine_for("expiry")
        code, _ = said(engine.cli("enforce", "block", "192.0.2.0/24", "--for", "1m", ok=False))
        placed, began = sorted(rules()) == drops("192.0.2.0/24"), time.monotonic()
        engine.kill9()
        time.sleep(3)
        kept = sorted(rules()) == drops("192.0.2.0/24")
        engine.start()
        gone = wait_for(lambda: not rules(), 90)
        check("range expiry", code == 0 and placed and kept and gone and served(ALL)[0] == list(ALL),
              f"1m block, engine killed and restarted: gone after {time.monotonic() - began:.0f} s, rules {rules()}")

    with part("range by a policy"):
        engine = engine_for("policy", widen=3)
        for n, address in enumerate(INSIDE[:3]):
            guess(KEY, address)
            wait_for(lambda: len(rules()) >= 2 * (n + 1), 30)
            if n == 1:
                check("range not yet", sorted(rules()) == drops(*INSIDE[:2]) and served(INSIDE)[0] == [INSIDE[2], INSIDE[3]],
                      f"after two attackers only they are blocked: {rules()}")
        check("range widened", sorted(rules()) == drops(*INSIDE[:2], "192.0.2.0/24"), f"after the third attacker: {rules()}")
        open_, shut = served(ALL)
        check("range widened traffic", shut == list(INSIDE) and open_ == list(OUTSIDE), f"no page for {shut}, pages for {open_}")
        record = [r for r in engine.history() if r["target"] == "192.0.2.0/24"]
        check("range record", record and record[0].get("effect") == "rule_present" and "3 addresses" in record[0]["details"], json.dumps(record)[:300])
        code, _ = said(engine.cli("enforce", "undo", "192.0.2.0/24", ok=False))
        check("range undo leaves attackers", code == 0 and sorted(rules()) == drops(*INSIDE[:2]) and served(INSIDE)[0] == [INSIDE[2], INSIDE[3]],
              f"exit {code}, rules {rules()}")

    finish()


if __name__ == "__main__":
    main()
