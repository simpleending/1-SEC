"""The addresses that a real CrowdSec blocks, read from its local API.

cscli adds and removes the decisions, and lists them as the truth. The engine
reads the list once an hour, so the test sets the time of the stored copy back
and restarts the engine in place of waiting.

Needs: docker, CROWDSEC_IMAGE, root, ONESEC_BIN.
"""
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

from lib import Engine, check, free_port, run_row, sh, wait
from list_servers import compare, feed

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test blocks addresses in a CrowdSec. It runs only on a CI runner.")

ROW = "CROWDSEC"
MATCH, FAILED = "threat_feed_match", "threat_feed_download_failed"
PORT = free_port()


def cscli(*args):
    return sh("docker", "exec", "lab-crowdsec", "cscli", *args).stdout


def decide(*args):
    cscli("decisions", "add", *args, "--reason", "lab")


def blocked():
    """What CrowdSec itself says that it blocks."""
    found = set()
    for alert in json.loads(cscli("decisions", "list", "-o", "json") or "null") or []:
        found |= {(d["scope"].lower(), d["type"], d["value"]) for d in alert["decisions"] if not d.get("simulated")}
    return found


def hour_later(engine):
    """Restart with a copy that is two hours old."""
    engine.stop()
    for file in glob.glob(os.path.join(engine.folder, "**", "threat-feeds", "*"), recursive=True):
        os.utime(file, (time.time() - 7200,) * 2)
    engine.start()


def holds(engine, count):
    got = wait(lambda: (f := feed(engine)) and f["Active"] == count and f, 40) or feed(engine)
    return got.get("Active") == count, got


def key_works(key):
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/decisions", headers={"X-Api-Key": key})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError:
        return 0


def main():
    sh("docker", "run", "-d", "--name", "lab-crowdsec", "-p", f"127.0.0.1:{PORT}:8080", "-e", "DISABLE_ONLINE_API=true", "-e", "DISABLE_AGENT=true",
       "-v", "lab-crowdsec:/var/lib/crowdsec/data",       os.environ["CROWDSEC_IMAGE"])
    if not wait(lambda: sh("docker", "exec", "lab-crowdsec", "cscli", "lapi", "status", check_exit=False).returncode == 0 or key_works("x") in (401, 403), 90, 2):
        said = sh("docker", "logs", "lab-crowdsec", check_exit=False)
        raise RuntimeError("CrowdSec does not answer: " + sh("docker", "ps", "-a").stdout + (said.stdout + said.stderr)[-2000:])
    key = cscli("bouncers", "add", "1sec", "-o", "raw").strip()
    check(f"{ROW} setup", key_works(key) == 200 and key_works("wrong") in (401, 403), "the key works for curl, a wrong one does not")
    os.environ["CROWDSEC_KEY"] = key

    decide("--ip", "45.9.148.10", "--duration", "24h")
    decide("--ip", "45.9.148.11", "--duration", "24h", "--type", "captcha")
    decide("--ip", "2a0f:9400:7::5", "--duration", "24h")
    decide("--range", "45.9.150.0/24", "--duration", "24h")
    decide("--ip", "45.9.148.12", "--duration", "45s")
    decide("--ip", "45.9.148.12", "--duration", "40s")  # twice on purpose
    decide("--ip", "192.168.7.7", "--duration", "24h")  # one's own network
    decide("--scope", "Country", "--value", "XK", "--duration", "24h")
    decide("--scope", "username", "--value", "anna", "--duration", "24h")
    decide("--ip", "45.9.148.13", "--duration", "24h", "--type", "throttle")  # a kind that does not block
    print("cscli lists", sorted(blocked()), flush=True)

    entry = {"url": f"http://127.0.0.1:{PORT}", "kind": "crowdsec", "token_env": "CROWDSEC_KEY"}
    engine = Engine({"network_guardian": {"threat_feed": {"downloads": [entry], "check_seconds": 1}}})
    try:
        engine.start()
        good, got = holds(engine, 5)
        check(f"{ROW} first list", good and got.get("LeftOutPrivate") == 1, f"four addresses and a range, one private address left out: {got}")
        compare(engine, [("address", a) for a in ("45.9.148.10", "45.9.148.11", "2a0f:9400:7::5", "45.9.150.77", "45.9.148.12")],
                [("address", a) for a in ("45.9.148.13", "45.9.151.1", "45.9.148.9", "192.168.7.7")])
        check(f"{ROW} no failure", not engine.alerts("network_guardian", FAILED), "no alert about the download")

        # Remove, add and let one run out.
        cscli("decisions", "delete", "--ip", "45.9.148.10")
        decide("--ip", "45.9.148.20", "--duration", "24h")
        gone = wait(lambda: not any(v == "45.9.148.12" for _, _, v in blocked()), 90, 3)
        check(f"{ROW} ran out", gone, "cscli lists the short block no more")
        hour_later(engine)
        good, got = holds(engine, 4)
        told = {a["id"] for a in engine.alerts("network_guardian", MATCH)}
        check(f"{ROW} second list", good, str(got))
        for address in ("45.9.148.10", "45.9.148.12", "45.9.148.20"):
            engine.send({"source": "lab", "severity": "INFO", "summary": "seen", "source_ip": "10.77.0.6", "type": "network_connection", "dest_ip": address, "details": {"dest_port": 443}})
        wait(lambda: len(engine.alerts("network_guardian", MATCH)) > len(told), 20)
        time.sleep(3)
        new = json.dumps([a for a in engine.alerts("network_guardian", MATCH) if a["id"] not in told])
        check(f"{ROW} changes", "45.9.148.20" in new and "45.9.148.10" not in new and "45.9.148.12" not in new, "an alert for the new block, none for the removed one and the one that ran out")

        # CrowdSec is gone: the last copy stays in use, and the engine says so.
        sh("docker", "stop", "-t", "5", "lab-crowdsec")
        check(f"{ROW} server gone setup", key_works(key) == 0, "nobody answers on the port")
        hour_later(engine)
        failed = wait(lambda: engine.alerts("network_guardian", FAILED), 40)
        good, got = holds(engine, 4)
        check(f"{ROW} server gone", good and len(failed) == 1 and failed[0]["severity"] == "LOW" and got.get("LastError"), f"{failed and failed[0]['description']}: {got}")
        sh("docker", "start", "lab-crowdsec")
        wait(lambda: key_works(key) == 200, 60, 1)
        hour_later(engine)
        ok = wait(lambda: (f := feed(engine)) and f["Active"] == 4 and not f.get("LastError") and f, 40)
        check(f"{ROW} server back", ok, str(ok or feed(engine)))

        # The last block is removed. An empty list is an answer, not a failure.
        cscli("decisions", "delete", "--all")
        check(f"{ROW} all removed setup", not blocked(), "cscli lists nothing")
        hour_later(engine)
        good, got = holds(engine, 0)
        check(f"{ROW} all removed", good and not got.get("LastError"), str(got))
        check(f"{ROW} key", key not in json.dumps(engine.alerts()) + json.dumps(engine.get("/api/v1/status")) + json.dumps(engine.get("/api/v1/modules")) + open(engine.log, errors="replace").read(), "the key stands in no alert, status or log")
    finally:
        engine.stop()

    decide("--ip", "45.9.148.30", "--duration", "24h")
    os.environ["CROWDSEC_KEY"] = "wrong" + "0" * 30
    with Engine({"network_guardian": {"threat_feed": {"downloads": [entry], "check_seconds": 1}}}, name="wrong") as other:
        told = wait(lambda: other.alerts("network_guardian", FAILED), 40)
        check(f"{ROW} wrong key", told and "40" in told[0]["description"] and "wrong0" not in json.dumps(told) and not feed(other).get("Active"), f"{told and told[0]['description']}")
    os.environ["CROWDSEC_KEY"] = key
    bad = Engine({"network_guardian": {"threat_feed": {"downloads": [dict(entry, url="http://198.51.100.7:8080")]}}}, name="far").validate()
    check(f"{ROW} another computer without TLS", bad.returncode != 0 and "https" in bad.stdout + bad.stderr, (bad.stdout + bad.stderr).strip()[-300:])


run_row(ROW, main)
