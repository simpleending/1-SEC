"""COLLECT-json: real AWS CloudTrail records, forwarded one per line.

The records are a public, MIT-licensed capture from a real AWS account under a
Stratus Red Team attack simulation: github.com/invictus-ir/aws_dataset.
"""

import collections
import glob
import hashlib
import json
import re
import time

from harness import Engine, check, file_lines, main, note, run

ROW = "COLLECT-json"
REPO = "https://github.com/invictus-ir/aws_dataset"
COMMIT = "4667aa9c26330bc3317ed8bd526f4b83cff13602"
SHA256 = "0edcc3df3723ac584708af1aa865710ff13c3a7c934a6b83a8c7406e02f9ca1f"
LOG = "/var/log/cloudtrail.json"


def records():
    run("git", "clone", "-q", REPO, "downloads/aws_dataset")
    run("git", "-C", "downloads/aws_dataset", "checkout", "-q", COMMIT)
    found = []
    for path in sorted(glob.glob("downloads/aws_dataset/CloudTrail/*.json")):
        with open(path) as f:
            found += json.load(f)["Records"]
    text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in found)
    got = hashlib.sha256(text.encode()).hexdigest()
    check(f"{ROW} data", got == SHA256, f"{len(found)} real records, sha256 of the JSON lines {got}")
    return found


def unnamed(text):
    """The capture is public data; the names in it stay out of this log."""
    return re.sub(r"(user|assumed-role)/[\w.@+=,-]+", r"\1/<name>", text)


def forward(items, pause=0.0):
    """Appends records the way a log forwarder does."""
    for start in range(0, len(items), 50):
        with open(LOG, "a") as f:
            f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in items[start:start + 50]))
        time.sleep(pause)


def reads(record):
    return record.get("readOnly") is True and not record.get("errorCode")


def test():
    import os
    os.makedirs("downloads", exist_ok=True)
    all_records = records()
    looking = [r for r in all_records if reads(r)]
    rest = [r for r in all_records if not reads(r)]
    note("most frequent calls: " + str(collections.Counter(r["eventName"] for r in all_records).most_common(40)))
    note("sign-ins: " + str(collections.Counter((r["eventName"], str(r.get("responseElements"))[:80])
                                                for r in all_records if "Login" in r["eventName"])))
    run("rm", "-f", LOG)
    engine = Engine([("json", LOG)]).start()
    open(LOG, "w").close()
    engine.wait_open()

    # The capture is an attack simulation from end to end, so it has no ordinary
    # period to judge. The read-only calls go first, as their own block.
    forward(looking, 0.05)
    engine.settle()
    note("alerts from the read-only calls: " +
         str(collections.Counter(f"{a['severity']} {a['title']}" for a in engine.alerts())))

    half = len(rest) // 2
    forward(rest[:half], 0.05)
    engine.settle()
    # Rotation while the engine runs.
    with open("/etc/logrotate.d/cloudtrail-test", "w") as f:
        f.write(f"{LOG} {{\n  su root root\n  rotate 5\n  create 0644 root root\n}}\n")
    run("logrotate", "-f", "/etc/logrotate.d/cloudtrail-test")
    forward(rest[half:], 0.05)
    engine.settle()

    alerts = engine.alerts()
    note("all alerts: " + str(collections.Counter(f"{a['severity']} {a['module']} {a['title']}" for a in alerts)))
    changes = [r for r in rest if r["eventName"] in ("StopLogging", "DeleteTrail")]
    found = [a for a in alerts if a["title"] == "Cloud Recording Or Detection Turned Off"]
    check(f"{ROW} alert", bool(changes) and bool(found),
          f"the capture has {len(changes)} calls that stop or delete the audit trail; alerts about it: {len(found)}")
    for r in changes:
        note(f"{r['eventName']} at {r['eventTime']} error={r.get('errorCode')} "
             f"trail={(r.get('requestParameters') or {}).get('name')}")
    for a in found[:3]:
        note(f"{a['severity']}: {unnamed(a['description'])[:300]}")
    if found:
        text = " ".join(a["description"] for a in found)
        check(f"{ROW} names", "arn:aws:" in text and any(r["eventName"].lower() in text.lower() for r in changes), unnamed(text)[:400])

    # A record in a cloud's log is no visit to this computer.
    network = [a for a in alerts if a["module"] == "network_guardian"]
    for title in sorted({a["title"] for a in network}):
        first = next(a for a in network if a["title"] == title)
        note(f"network_guardian: {title}: {first['description'][:300]}")
    history = json.loads(engine.get("/api/v1/enforce/history?limit=100000")).get("records") or []
    blocks = collections.Counter((r["status"], r.get("target")) for r in history if r.get("action") == "block_ip")
    note(f"block_ip records (status, address): {blocks}")
    if network:
        found_ip = re.search(r"\d+\.\d+\.\d+\.\d+", network[0]["description"]).group()
        record = next((r for r in rest if r.get("sourceIPAddress") == found_ip), {})
        kept = ("eventTime", "eventSource", "eventName", "sourceIPAddress", "readOnly", "eventType", "errorCode")
        note("raw record, a cloud call logged with that address (names left out): " +
             json.dumps({k: record[k] for k in kept if k in record}))
    check(f"{ROW} no network alarm", not network,
          f"{len(network)} network alerts from cloud audit records: " +
          str(collections.Counter(f"{a['severity']} {a['title']}" for a in network)))
    check(f"{ROW} no address block", not any(status != "SKIPPED" for status, _ in blocks),
          f"address blocks the engine would run for cloud audit records: "
          f"{ {k: v for k, v in blocks.items() if k[0] != 'SKIPPED'} }")
    engine.account(ROW, file_lines(LOG + "*"))
    check(f"{ROW} total", engine.lines() == len(all_records), f"{len(all_records)} records forwarded, {engine.lines()} lines counted")
    run("rm", "-f", "/etc/logrotate.d/cloudtrail-test")


main(test)
