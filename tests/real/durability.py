"""kill -9 under load: no accepted event lost, settings and alert reviews kept.

Usage (as root, on a CI runner): durability.py ./1sec

Each event is an attack from its own address, so each one must end up as an
alert after the restart, and in the archive on disk.
"""
import concurrent.futures
import gzip
import hashlib
import json
import threading
import time
import zlib

from lib import Engine, api, check, finish, new_key, note, part, send

KEY = new_key()
SETTINGS = """bus:
  data_dir: "./data/nats"
alerts:
  max_store: 20000
  review_dir: ./data/reviews
archive:
  enabled: true
  dir: ./data/archive
enforcement:
  enabled: true
  dry_run: true
  preset: lax
  global_allow_list: ["192.0.2.7"]
"""


def address(n):
    return f"45.{n // 65000}.{(n // 250) % 256}.{n % 250 + 1}"


def attack(n):
    return send(KEY, "http_request", "request", {"path": f"/item/{n}", "method": "GET",
                "body": f"{n}' UNION SELECT username, password FROM users--"}, source_ip=address(n))


def load(engine, accepted, start, enough):
    """Send from 8 threads and kill the engine while they are still sending."""
    stop = threading.Event()
    counter = iter(range(start, start + 100000))
    lock = threading.Lock()

    def sender():
        while not stop.is_set():
            with lock:
                n = next(counter)
            try:
                event = attack(n)  # returns only for HTTP 202
            except Exception:  # not answered 202, so not accepted
                time.sleep(0.02)
                continue
            with lock:
                accepted[address(n)] = event

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for _ in range(8):
            pool.submit(sender)
        end, target = time.monotonic() + 60, len(accepted) + enough
        while len(accepted) < target and time.monotonic() < end:
            time.sleep(0.05)
        # Kill at the worst moment: when alerts are still waiting to be written, if that happens here.
        end = time.monotonic() + 10
        while True:
            bus = (api("GET", "/api/v1/metrics", KEY)[1] or {}).get("bus") or {}
            if (bus.get("observer_reports_pending") or 0) >= 5 or time.monotonic() > end:
                break
        note("alert reporting queue just before the kill: " + ", ".join(
            f"{k.removeprefix('observer_reports_')}={bus.get(k)}" for k in
            ("observer_reports_pending", "observer_reports_rejected", "observer_reports_capacity")))
        engine.kill9()
        time.sleep(0.3)
        stop.set()
    return len(accepted)


def alerts():
    return api("GET", "/api/v1/alerts?limit=20000", KEY)[1]["alerts"]


def settle(wanted):
    """Wait until every wanted address has an alert, or nothing changes for 3 minutes."""
    last, since = -1, time.monotonic()
    while True:
        have = {(a.get("metadata") or {}).get("source_ip") for a in alerts()}
        missing = wanted - have
        if not missing:
            return missing
        if len(missing) != last:
            last, since = len(missing), time.monotonic()
        if time.monotonic() - since > 180:  # the broker redelivers after 2 minutes
            return missing
        time.sleep(3)


def archived(folder):
    ids = set()
    for file in folder.rglob("*"):
        if not file.is_file():
            continue
        data = file.read_bytes()
        if data[:2] == b"\x1f\x8b":
            text = b""
            while data:  # one gzip member after another; the last may be cut by the kill
                member = zlib.decompressobj(31)
                try:
                    text += member.decompress(data)
                except zlib.error:
                    break
                data = member.unused_data
        else:
            text = data
        ids.update(text.decode(errors="replace").split('"'))
    return ids


def main():
    accepted = {}
    engine = Engine("durability", SETTINGS, env={"ONESEC_API_KEY": KEY})
    with part("Q6 reviews before the kill"):
        engine.start()
        for n in range(1, 4):
            accepted[address(n)] = attack(n)
        missing = settle(set(accepted))
        first = {(a.get("metadata") or {}).get("source_ip"): a["id"] for a in alerts()}
        engine.cli("alerts", "false-positive", first[address(1)], "--note", "rt nightly backup")
        engine.cli("alerts", "ack", first[address(2)])
        settings_before = hashlib.sha256((engine.home / "1sec.yaml").read_bytes()).hexdigest()
        reviews_before = engine.cli("alerts", "reviews").stdout
        engine.kill9()
        check("Q6 setup", not missing and "rt nightly backup" in reviews_before, "3 alerts, one marked false positive with a note")

    with part("Q6 kill -9 under load"):
        engine.start()
        count = load(engine, accepted, 10, enough=800)
        note(f"{count} events were answered 202 before the first kill")
        engine.start()
        time.sleep(1)
        engine.kill9()  # once more, while it is still catching up
        engine.start()
        count = load(engine, accepted, 100000, enough=400)
        engine.start()
        missing = settle(set(accepted))
        check("WALK-A accepted events analysed", len(accepted) >= 1000 and not missing,
              f"{len(accepted)} events accepted across 3 kills; without an alert after restart: {len(missing)} {sorted(missing)[:5]}")
        by_address = {}
        for a in alerts():
            by_address.setdefault((a.get("metadata") or {}).get("source_ip"), []).append(a)
        twice = sum(len(v) > 1 for k, v in by_address.items() if k in accepted)
        note(f"addresses with more than one alert (an event analysed again): {twice}")
        if missing:  # tells apart "lost" from "stored, but not read back at that start"
            engine.stop()
            engine.start()
            time.sleep(3)
            later = set(accepted) - {(a.get("metadata") or {}).get("source_ip") for a in alerts()}
            note(f"after one more restart, accepted events still without an alert: {len(later)} (before: {len(missing)})")

    with part("Q6 reviews and settings after the kills"):
        engine.start()
        now = {a["id"]: a["status"] for a in alerts()}
        reviews = engine.cli("alerts", "reviews").stdout
        check("Q6 alert statuses kept", now.get(first[address(1)]) == "FALSE_POSITIVE"
              and now.get(first[address(2)]) == "ACKNOWLEDGED" and now.get(first[address(3)]) == "OPEN",
              f"statuses after 3 kills: {[now.get(first[address(n)]) for n in (1, 2, 3)]}")
        check("Q6 reviews kept", "rt nightly backup" in reviews and first[address(1)][:8] in reviews,
              f"1sec alerts reviews: {[l.strip() for l in reviews.splitlines() if 'backup' in l][:2]}")
        check("Q6 settings kept", hashlib.sha256((engine.home / "1sec.yaml").read_bytes()).hexdigest() == settings_before
              and api("GET", "/api/v1/status", KEY)[0] == 200, "the settings file is unchanged and the engine runs from it")
        engine.stop()  # flushes the archive
        ids = archived(engine.home / "data/archive")
        lost = [a for a, event in accepted.items() if event not in ids]
        check("WALK-A accepted events archived", not lost,
              f"{len(accepted) - len(lost)} of {len(accepted)} accepted event IDs are in the archive; missing {lost[:5]}")

    finish()


if __name__ == "__main__":
    main()
