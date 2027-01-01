"""Webhooks from the real engine to a real receiver on another network.

Usage (as root, on a CI runner): webhooks.py ./1sec

The engine refuses loopback and private receivers. The receiver therefore runs
in a network namespace with an address from a documentation range
(203.0.113.0/24), which the engine treats as public. No account or outside
service is used.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

from lib import Engine, api, check, finish, folder, new_key, note, part, send, sh, wait_for

KEY = new_key()
PUBLIC, PRIVATE = "203.0.113.50", "10.99.0.50"
ROOM = folder("receiver")
URL = f"http://{PUBLIC}:8000/hook"
receivers = []
sent = 0


def network():
    sh("ip", "netns", "add", "rcv")
    sh("ip", "link", "add", "h-rcv", "type", "veth", "peer", "name", "n-rcv")
    sh("ip", "link", "set", "n-rcv", "netns", "rcv")
    inside = ("ip", "netns", "exec", "rcv", "ip")
    for here, there in (("203.0.113.1", PUBLIC), ("10.99.0.1", PRIVATE)):
        sh("ip", "addr", "add", f"{here}/24", "dev", "h-rcv")
        sh(*inside, "addr", "add", f"{there}/24", "dev", "n-rcv")
    sh("ip", "link", "set", "h-rcv", "up")
    sh(*inside, "link", "set", "n-rcv", "up")
    sh(*inside, "link", "set", "lo", "up")


def answer(status):
    (ROOM / "answer").write_text(str(status))


def up(address=PUBLIC, netns=True):
    command = [sys.executable, "-B", str(Path(__file__).with_name("receiver.py")), address, "8000", str(ROOM)]
    process = subprocess.Popen((["ip", "netns", "exec", "rcv"] if netns else []) + command)
    time.sleep(1.5)
    if process.poll() is not None:
        raise RuntimeError("the receiver did not start")
    receivers.append(process)


def down():
    for process in receivers:
        process.kill()
        process.wait()
    receivers.clear()


def got(status=None):
    file = ROOM / "got.jsonl"
    rows = [json.loads(l) for l in file.read_text("utf-8").splitlines()] if file.exists() else []
    return [r for r in rows if status is None or r["status"] == status]


def attack(count):
    """Report requests that the injection check raises an alert for, each from its own address."""
    global sent
    for _ in range(count):
        sent += 1
        send(KEY, "http_request", "request", {"path": f"/item/{sent}", "method": "GET",
             "body": f"{sent}' UNION SELECT username, password FROM users--"},
             source_ip=f"198.51.{100 + sent // 200}.{sent % 200 + 1}")


def alert_ids(engine):
    return {a["id"] for a in engine.alerts()}


def new_alerts(engine, before, count):
    """The alerts the last reports raised, once no further alert has come for 5 seconds."""
    wait_for(lambda: len(alert_ids(engine) - before) >= count, 30)
    found, since = set(), time.monotonic()
    while time.monotonic() - since < 5:
        now = alert_ids(engine) - before
        if now != found:
            found, since = now, time.monotonic()
        time.sleep(0.5)
    return found


def delivered_ids(ids, status=200):
    bodies = [r["body"] for r in got(status)]
    return {i for i in ids if any(i in body for body in bodies)}


def times_delivered(ids):
    bodies = [r["body"] for r in got(200)]
    return {i: sum(i in b for b in bodies) for i in ids}


def stats():
    return api("GET", "/api/v1/enforce/webhooks/stats", KEY)[1]


def dead():
    return api("GET", "/api/v1/enforce/webhooks/dead-letters?limit=1000", KEY)[1]["dead_letters"]


def pending(engine):
    return len(list((engine.home / "data/deliveries").glob("**/pending/*.json")))


def settings(urls, extra=""):
    return f"""bus:
  data_dir: "./data/nats"
alerts:
  max_store: 10000
  webhook_urls: {json.dumps(urls)}
  delivery_dir: ./data/deliveries
{extra}"""


def main():
    with part("GAP-P1-WITNESS setup"):
        network()

    everything = set()
    engine = Engine("webhooks", settings([URL]), env={"ONESEC_API_KEY": KEY})

    with part("C10 receiver up"):
        answer(200)
        up()
        engine.start()
        attack(20)
        ids = new_alerts(engine, set(), 20)
        everything |= ids
        wait_for(lambda: len(delivered_ids(ids)) == len(ids), 40)
        arrived = delivered_ids(ids)
        check("GAP-P1-WITNESS delivered", len(ids) >= 20 and arrived == ids and all(n == 1 for n in times_delivered(ids).values()),
              f"{sent} events sent, {len(ids)} alerts stored, {len(arrived)} of them at the receiver, requests there {len(got())}")
        count = wait_for(lambda: stats()["alerts"]["delivered"] == len(got(200)) and stats(), 20) or stats()
        check("METRIC-01 counts when up", count["alerts"]["delivered"] == len(got(200)) == len(ids)
              and len(count["alerts"]["recent_receipts"]) == len(ids) and not dead(),
              f"engine says delivered={count['alerts']['delivered']}, receipts={len(count['alerts']['recent_receipts'])}, "
              f"dead={len(dead())}; receiver counted {len(got(200))}")

    with part("C10 receiver away, engine killed"):
        down()
        engine.start()
        old = alert_ids(engine)
        before_requests = len(got())
        attack(20)
        ids = new_alerts(engine, old, 20)
        everything |= ids
        stored = wait_for(lambda: pending(engine) >= len(ids) and pending(engine), 20)
        check("C10 stored while away", stored and len(ids) >= 20,
              f"receiver away: {len(ids)} new alerts, {pending(engine)} deliveries stored on disk, dead={len(dead())}")
        time.sleep(100)  # longer than all retries (31 s) and the 60 s pause after them
        check("C10 past the retries", pending(engine) == len(ids) and not dead() and len(got()) == before_requests,
              f"after 100 s away: {pending(engine)} still stored, dead={len(dead())}, open circuits {stats()['alerts']['open_circuits']}")
        before = alert_ids(engine)
        engine.kill9()
        engine.start()
        told = new_alerts(engine, before, 1)  # the engine says that it was ended by force
        ids |= told
        everything |= told
        time.sleep(5)
        check("RISK-02 kept through kill -9", pending(engine) == len(ids) and not dead(),
              f"after kill -9 and restart: {pending(engine)} of {len(ids)} still stored")
        up()
        wait_for(lambda: len(delivered_ids(ids)) == len(ids), 180)
        arrived, copies = delivered_ids(ids), times_delivered(ids)
        wait_for(lambda: pending(engine) == 0, 20)
        check("C10 delivered after return", arrived == ids and pending(engine) == 0 and not dead(),
              f"{len(arrived)} of {len(ids)} at the receiver, {sum(n > 1 for n in copies.values())} more than once, "
              f"stored={pending(engine)}, dead={len(dead())}")
        check("METRIC-01 counts after outage", stats()["alerts"]["delivered"] == len(ids),
              f"engine says delivered={stats()['alerts']['delivered']} since its restart, receiver got {len(ids)}")

    with part("RISK-02 kill soon after the alerts"):
        down()
        engine.start()
        old = alert_ids(engine)
        attack(10)
        ids = new_alerts(engine, old, 10)
        everything |= ids
        time.sleep(3)
        engine.kill9()
        up()
        engine.start()
        wait_for(lambda: len(delivered_ids(ids)) == len(ids), 120)
        check("RISK-02 kill after 3 s", len(ids) >= 10 and delivered_ids(ids) == ids,
              f"killed 3 s after {len(ids)} alerts, receiver away; after restart {len(delivered_ids(ids))} arrived")

    with part("C10 server error, then fine"):
        engine.start()
        old = alert_ids(engine)
        answer(500)
        attack(3)
        ids = new_alerts(engine, old, 3)
        everything |= ids
        wait_for(lambda: len(delivered_ids(ids, 500)) == len(ids), 20)
        answer(200)
        wait_for(lambda: delivered_ids(ids) == ids, 120)
        check("C10 retry after 500", delivered_ids(ids, 500) and delivered_ids(ids) == ids and not dead(),
              f"{len(delivered_ids(ids, 500))} of {len(ids)} were answered 500 first, {len(delivered_ids(ids))} arrived after, dead={len(dead())}")
        engine.stop()
        engine.start()  # closes the circuit for the next part

    with part("C10 receiver refuses"):
        engine.start()
        old = alert_ids(engine)
        answer(400)
        attack(3)
        ids = new_alerts(engine, old, 3)
        everything |= ids
        letters = wait_for(lambda: len(dead()) == len(ids) and dead(), 30) or dead()
        listed = engine.cli("enforce", "webhooks", "dead-letters", "--format", "json").stdout
        check("C10 refused is listed", len(letters) == len(ids) and all(l["delivery"]["id"] in listed for l in letters)
              and all("400" in l["last_error"] for l in letters),
              f"{len(letters)} failed deliveries for {len(ids)} alerts: {sorted({l['last_error'] for l in letters})}")
        before = alert_ids(engine)
        engine.kill9()
        engine.start()
        ids |= new_alerts(engine, before, 1)
        kept = wait_for(lambda: len(dead()) == len(ids) and dead(), 30) or dead()
        check("RISK-02 refused kept", len(kept) == len(ids), f"after kill -9: {len(kept)} failed deliveries still listed")
        answer(200)
        for letter in kept:
            engine.cli("enforce", "webhooks", "retry", letter["delivery"]["id"], ok=False)
        wait_for(lambda: delivered_ids(ids) == ids, 60)
        check("C10 retry by hand", delivered_ids(ids) == ids and not dead(),
              f"after 'enforce webhooks retry': {len(delivered_ids(ids))} of {len(ids)} arrived, failed left {len(dead())}")

    with part("C10 redirect"):
        engine.start()
        old = alert_ids(engine)
        answer(302)
        attack(1)
        ids = new_alerts(engine, old, 1)
        letters = wait_for(dead, 30) or []
        check("C10 redirect refused", letters and not any(r["path"] == "/moved" for r in got())
              and "redirect" in letters[0]["last_error"],
              f"failed: {[l['last_error'] for l in letters]}, requests to the new address: {sum(r['path'] == '/moved' for r in got())}")
        answer(200)

    with part("C10 private and loopback receivers"):
        engine.stop()
        down()
        up()  # listens on the public address only
        for label, url, address, netns in (("private", f"http://{PRIVATE}:8000/private", PRIVATE, True),
                                           ("loopback", "http://127.0.0.1:8000/loopback", "127.0.0.1", False)):
            up(address, netns)
            before = len(got())
            other = Engine(f"refuse-{label}", settings([url]), env={"ONESEC_API_KEY": KEY}).start()
            attack(1)
            letters = wait_for(dead, 30) or []
            check(f"C10 {label} receiver refused", letters and len(got()) == before and "public" in letters[0]["last_error"],
                  f"{url}: requests that arrived {len(got()) - before}, failed delivery: {[l['last_error'] for l in letters]}")
            other.stop()
        down()

    with part("GAP-P1-WITNESS response webhook"):
        action = f"""enforcement:
  enabled: true
  dry_run: false
  preset: safe
  policies:
    injection_shield:
      enabled: true
      min_severity: LOW
      cooldown_seconds: 1
      max_actions_per_min: 100
      actions:
        - action: webhook
          min_severity: LOW
          params:
            url: "http://{PUBLIC}:8000/action"
"""
        engine = Engine("action", f'bus:\n  data_dir: "./data/nats"\nalerts:\n  delivery_dir: ./data/deliveries\n{action}',
                        env={"ONESEC_API_KEY": KEY}).start()
        attack(5)  # receiver is away
        new_alerts(engine, set(), 5)
        ids = {a["id"] for a in engine.alerts() if a["module"] == "injection_shield"}  # the policy's own alerts
        wait_for(lambda: pending(engine) >= len(ids), 20)
        held = pending(engine)
        engine.kill9()
        answer(200)
        up()
        engine.start()
        wait_for(lambda: delivered_ids(ids) == ids, 150)
        arrived = [r for r in got(200) if r["path"] == "/action"]
        check("GAP-P1-WITNESS response action", len(ids) >= 5 and held >= len(ids) and delivered_ids(ids) == ids and arrived,
              f"webhook action with receiver away: {held} stored, after kill -9 and restart {len(delivered_ids(ids))} "
              f"of {len(ids)} injection_shield alerts at {URL.rsplit('/', 1)[0]}/action")
        down()

    note(f"{sent} events, {len(everything)} alerts, {len(got())} requests at the receiver")
    finish()


if __name__ == "__main__":
    try:
        main()
    finally:
        down()
