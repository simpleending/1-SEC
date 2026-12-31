"""COLLECT-json: real AWS CloudTrail records, forwarded one per line.

The records are a public, MIT-licensed capture from a real AWS account under a
Stratus Red Team attack simulation: github.com/invictus-ir/aws_dataset.
"""

import collections
import glob
import hashlib
import json
import time

from harness import Engine, check, file_lines, main, note, run

ROW = "COLLECT-json"
REPO = "https://github.com/invictus-ir/aws_dataset"
COMMIT = "4667aa9c26330bc3317ed8bd526f4b83cff13602"
SHA256 = "PIN"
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

    # Ordinary period: the read-only calls of the capture.
    before = {a["id"] for a in engine.alerts()}
    forward(looking, 0.05)
    engine.settle()
    new = [a for a in engine.alerts() if a["id"] not in before]
    serious = [a for a in new if a["severity"] in ("HIGH", "CRITICAL")]
    note("alerts from read-only calls: " + str(collections.Counter(f"{a['severity']} {a['title']}" for a in new)))
    for a in serious[:5]:
        note("serious: " + a["description"][:300])
    check(f"{ROW} quiet", bool(looking) and not serious,
          f"{len(looking)} read-only records, {len(new)} alerts, {len(serious)} serious")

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
    found = [a for a in alerts if a["severity"] in ("HIGH", "CRITICAL")
             and ("StopLogging" in json.dumps(a) or "DeleteTrail" in json.dumps(a))]
    check(f"{ROW} alert", bool(changes) and bool(found),
          f"the capture has {len(changes)} calls that stop or delete the audit trail; alerts about them: {len(found)}")
    if found:
        text = found[0]["description"]
        check(f"{ROW} names", "arn:aws:" in text or "trail" in text.lower(), text[:400])
    engine.account(ROW, file_lines(LOG + "*"))
    check(f"{ROW} total", engine.lines() == len(all_records), f"{len(all_records)} records forwarded, {engine.lines()} lines counted")
    run("rm", "-f", "/etc/logrotate.d/cloudtrail-test")


main(test)
