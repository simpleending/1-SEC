"""M01: a real public block list and real Suricata records, matched by the engine.

The Spamhaus DROP list is free to use with attribution. Its listed addresses are
placed on a second network namespace on this runner, so no packet leaves it.
Suricata records the connections and DNS lookups; this script posts its records
to the documented event API.

Needs root, suricata, dig, curl, the stix2 library, DROP_FILE, DOMAINS_FILE, ONESEC_BIN.
"""
import datetime
import ipaddress
import json
import os
import signal
import subprocess
import tempfile
import time

import stix2

from lib import Engine, check, kinds, run_row, sh, wait

ROW = "M01"
WORK = tempfile.mkdtemp(prefix="m01-")
STALE_MINUTES = 1


def listed_networks():
    """Entries of the downloaded list, one address inside each."""
    rows = []
    with open(os.environ["DROP_FILE"]) as f:
        header = []
        for line in f:
            if line.startswith(";"):
                header.append(line.strip())
                continue
            entry = line.split(";")[0].strip()
            if entry:
                rows.append(ipaddress.ip_network(entry))
    print("feed header: " + " | ".join(header[:4]), flush=True)
    print(f"feed entries: {len(rows)}", flush=True)
    return rows


def real_domain():
    with open(os.environ["DOMAINS_FILE"]) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[0] == "0.0.0.0" and "." in parts[1]:
                return parts[1]
    raise RuntimeError("no domain in the block list")


def stix_bundle(path, domain, active, expired, revoked):
    """A STIX 2.1 bundle made by the OASIS library."""
    now = datetime.datetime.now(datetime.timezone.utc)
    old = now - datetime.timedelta(days=400)

    def indicator(pattern, **extra):
        return stix2.v21.Indicator(pattern=pattern, pattern_type="stix", valid_from=extra.pop("valid_from", old), **extra)

    withdrawn = indicator(f"[ipv4-addr:value = '{revoked}']", created=old, modified=old)
    objects = [
        indicator(f"[domain-name:value = '{domain}']"),
        indicator(f"[ipv4-addr:value = '{active}']"),
        indicator(f"[ipv4-addr:value = '{expired}']", valid_until=now - datetime.timedelta(days=30)),
        withdrawn, withdrawn.revoke(),
        indicator("[url:value = 'http://example.org/x']"),
    ]
    with open(path, "w") as f:
        f.write(stix2.v21.Bundle(objects=objects, allow_custom=False).serialize())


def netns(*args):
    return sh("ip", "netns", "exec", "far", *args)


def build_network(far_addresses):
    sh("ip", "netns", "add", "far")
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", "far")
    for address in ("10.66.0.1/24", "10.88.0.1/24"):
        sh("ip", "addr", "add", address, "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    netns("ip", "link", "set", "lo", "up")
    netns("ip", "link", "set", "veth1", "up")
    for address in ("10.66.0.2/24", "10.88.0.2/24"):
        netns("ip", "addr", "add", address, "dev", "veth1")
    for address in far_addresses:
        netns("ip", "addr", "add", f"{address}/32", "dev", "veth1")
        sh("ip", "route", "replace", f"{address}/32", "via", "10.66.0.2", "dev", "veth0", "src", "10.66.0.1")
    netns("ip", "route", "add", "default", "via", "10.66.0.1")


def capture(name, traffic):
    """Run Suricata on the link while traffic() runs, and return its records."""
    folder = os.path.join(WORK, name)
    os.makedirs(folder)
    process = subprocess.Popen(["suricata", "-c", "/etc/suricata/suricata.yaml", "-i", "veth0", "-l", folder, "-k", "none", "-S", "/dev/null"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def started():
        try:
            with open(os.path.join(folder, "suricata.log")) as f:
                return "Engine started" in f.read()
        except OSError:
            return False

    try:
        if not wait(started, 60):
            raise RuntimeError("Suricata did not start")
        time.sleep(1)
        traffic()
        time.sleep(3)
    finally:
        process.send_signal(signal.SIGINT)
        output = process.communicate(timeout=60)[0]
    print(output[-600:], flush=True)
    with open(os.path.join(folder, "eve.json")) as f:
        return [json.loads(line) for line in f]


def events(records):
    """Suricata flow and DNS query records as documented 1-SEC events."""
    out = []
    for r in records:
        stamp = r.get("flow", {}).get("start") or r["timestamp"]
        at = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%f%z").isoformat()
        base = {"source": "suricata", "timestamp": at, "source_ip": r.get("src_ip"), "dest_ip": r.get("dest_ip")}
        if r["event_type"] == "flow" and r.get("proto") in ("TCP", "UDP"):
            out.append(dict(base, type="network_connection", summary="Suricata flow",
                            details={"protocol": r["proto"].lower(), "source_port": r.get("src_port"), "dest_port": r.get("dest_port")}))
        elif r["event_type"] == "dns" and r["dns"].get("type") == "query":
            out.append(dict(base, type="dns_query", summary="Suricata DNS query",
                            details={"domain": r["dns"]["rrname"], "query_type": r["dns"].get("rrtype")}))
    return out


def connect_out(address):
    sh("curl", "-sS", "--max-time", "5", "-o", "/dev/null", f"http://{address}:8080/")


def connect_in(source):
    netns("curl", "-sS", "--max-time", "5", "-o", "/dev/null", "--interface", source, "http://10.66.0.1:8081/")


def main():
    listed = [n for n in listed_networks() if 16 <= n.prefixlen <= 24]
    pick = {name: str(listed[i][10]) for name, i in (("outbound", 0), ("inbound", len(listed) // 2), ("later", -1))}
    stix_ip, expired, revoked, stale_ip, clean = "198.51.100.9", "203.0.113.5", "203.0.113.6", "203.0.113.7", "192.0.2.80"
    for address in (stix_ip, expired, revoked, stale_ip, clean):
        if any(ipaddress.ip_address(address) in n for n in listed):
            raise RuntimeError(f"documentation address {address} is on the list")
    domain = real_domain()
    print(f"listed addresses used: {pick}; domain from the StevenBlack list: {domain}", flush=True)

    drop, bundle, old = (os.path.join(WORK, name) for name in ("drop.txt", "indicators.json", "old-list.txt"))
    with open(os.environ["DROP_FILE"], "rb") as source, open(drop, "wb") as target:
        target.write(source.read())
    stix_bundle(bundle, domain, stix_ip, expired, revoked)
    with open(old, "w") as f:
        f.write(stale_ip + "\n")
    ten_days_ago = time.time() - 10 * 86400
    os.utime(old, (ten_days_ago, ten_days_ago))

    build_network([stix_ip, expired, revoked, stale_ip, clean, *pick.values()])
    servers = [subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for command in (
        ["ip", "netns", "exec", "far", "python3", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", WORK],
        ["python3", "-m", "http.server", "8081", "--bind", "10.66.0.1", "--directory", WORK])]
    time.sleep(2)

    # One connection from the second segment (nothing listens, the record is real either way).
    lab = capture("lab", lambda: netns("sh", "-c", "curl -s --max-time 3 --interface 10.88.0.2 http://10.88.0.1:9/ || true"))
    lab_seen = time.monotonic()

    def traffic():
        connect_out(pick["outbound"])
        connect_in(pick["inbound"])
        for address in (stix_ip, expired, revoked, stale_ip, clean):
            connect_out(address)
        connect_in("10.66.0.2")
        for name in (domain, "clean.example.org"):
            subprocess.run(["dig", "@10.66.0.2", "+tries=1", "+time=1", name], capture_output=True)

    # Let the second segment's records pass the stale limit before the first segment talks.
    time.sleep(max(0, STALE_MINUTES * 60 + 5 - (time.monotonic() - lab_seen)))
    records = capture("main", traffic)

    settings = {
        "threat_feed": {"files": [drop, bundle, old], "stale_after_hours": 72, "check_seconds": 1},
        "segment_coverage": {"stale_after_minutes": STALE_MINUTES, "segments": [
            {"name": "office", "cidr": "10.66.0.0/24"}, {"name": "lab", "cidr": "10.88.0.0/24"}, {"name": "cameras", "cidr": "10.77.0.0/24"}]},
    }
    missing = Engine({"network_guardian": {"threat_feed": {"files": [drop + ".missing"]}}}, folder=tempfile.mkdtemp(dir=WORK))
    done = missing.validate()
    check(ROW, done.returncode != 0, f"a configured feed file that does not exist: config --validate exits {done.returncode}")

    with Engine({"network_guardian": settings}, folder=WORK) as engine:
        def intel():
            return engine.evidence("network_guardian")["threat_intelligence"]

        feeds = {os.path.basename(f["File"]): f for f in intel()["Feeds"]}
        stix = feeds["indicators.json"]
        check(ROW, feeds["drop.txt"]["Indicators"] == len(listed_networks()) and feeds["drop.txt"]["Unsupported"] == 0
              and not feeds["drop.txt"]["Stale"], f"DROP list loaded: {feeds['drop.txt']['Indicators']} indicators, stale {feeds['drop.txt']['Stale']}")
        check(ROW, (stix["Kind"], stix["Active"], stix["Expired"], stix["Revoked"], stix["Unsupported"]) == ("stix-2.1", 2, 1, 1, 1),
              f"stix2 bundle: kind {stix['Kind']}, active {stix['Active']}, expired {stix['Expired']}, revoked {stix['Revoked']}, unsupported {stix['Unsupported']}")
        check(ROW, feeds["old-list.txt"]["Stale"], f"a ten-day-old list: stale {feeds['old-list.txt']['Stale']}")

        def post(rows):
            return [(event, engine.send(event)) for event in events(rows)]

        sent = post(lab) + post(records)
        print(f"posted {len(sent)} Suricata records", flush=True)
        time.sleep(3)

        def matches(wanted):
            """(alert types, records seen) for records that satisfy wanted(event)."""
            chosen = [event_id for event, event_id in sent if wanted(event)]
            found = [a for i in chosen for a in engine.alerts_for(i, "network_guardian") if a["type"].startswith("threat_feed")]
            return kinds(found), len(chosen), found

        flow = lambda source=None, dest=None: lambda e: e["type"] == "network_connection" and (source is None or e["source_ip"] == source) and (dest is None or e["dest_ip"] == dest)
        query = lambda name: lambda e: e["type"] == "dns_query" and e["details"]["domain"] == name
        for label, wanted, expect in (
            (f"connection to listed {pick['outbound']}", flow(dest=pick["outbound"]), ["threat_feed_match"]),
            (f"connection from listed {pick['inbound']}", flow(source=pick["inbound"]), ["threat_feed_match"]),
            (f"connection to the STIX address {stix_ip}", flow(dest=stix_ip), ["threat_feed_match"]),
            (f"DNS lookup of the STIX domain {domain}", query(domain), ["threat_feed_match"]),
            (f"connection to {stale_ip}, listed only in the old file", flow(dest=stale_ip), ["threat_feed_stale_match"]),
            (f"connection to {expired}, whose indicator ran out", flow(dest=expired), []),
            (f"connection to {revoked}, whose indicator was revoked", flow(dest=revoked), []),
            (f"connection to unlisted {clean}", flow(dest=clean), []),
            ("connection from unlisted 10.66.0.2", flow(source="10.66.0.2"), []),
            ("DNS lookup of clean.example.org", query("clean.example.org"), []),
        ):
            got, count, found = matches(wanted)
            detail = found[0]["description"][:160] if found else ""
            check(ROW, count > 0 and got == expect, f"{label}: {count} Suricata record(s), alerts {got} {detail}")

        status = intel()
        check(ROW, status["Matches"] >= 4 and status["StaleMatches"] >= 1 and status["ExpiredMatches"] >= 1,
              f"counters: matches {status['Matches']}, stale {status['StaleMatches']}, expired-only {status['ExpiredMatches']}")

        coverage = engine.evidence("network_guardian")["segment_coverage"]
        states = {s["Name"]: s["State"] for s in coverage["Segments"]}
        check(ROW, states == {"office": "seen", "lab": "stale", "cameras": "not_seen"} and coverage["OutsideEvents"] > 0,
              f"segments {states}, events from outside the declared segments {coverage['OutsideEvents']}")

        # A damaged replacement keeps the last good copy.
        with open(drop + ".part", "w") as f:
            f.write("<html>an error page</html>\n")
        os.replace(drop + ".part", drop)
        wait(lambda: engine.alerts("network_guardian", "threat_feed_reload_failed"), 20)
        sent[:] = post(capture("after", lambda: connect_out(pick["later"])))
        time.sleep(3)
        got, count, _ = matches(flow(dest=pick["later"]))
        after = {os.path.basename(f["File"]): f for f in intel()["Feeds"]}["drop.txt"]
        check(ROW, engine.alerts("network_guardian", "threat_feed_reload_failed") and after["LastError"] and got == ["threat_feed_match"],
              f"damaged DROP copy: reload alert raised, {after['Indicators']} indicators kept, later connection to {pick['later']} alerts {got}")

    for server in servers:
        server.kill()


run_row(ROW, main)
