"""What service accounts usually do, kept over real restarts of the engine.

The clock of the computer is put forward by 25 hours while the engine runs, so
that the first day of learning passes. Then the engine is restarted, its file is
changed, damaged and removed in several ways, and each time the engine must say
so and never believe a wrong file. The seal is checked with Python's own HMAC.

Needs root on a CI runner and ONESEC_BIN.
"""
import hashlib
import hmac
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from lib import Engine, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test changes the clock of the computer. It runs only on a CI runner.")

ROW = "SERVICE-MEMORY"
ACCOUNT, OFFICE, STRANGE = "robot-backup-7", "10.20.0.5", "10.20.0.99"
LOST = "service_account_memory_state"
WORK = tempfile.mkdtemp(prefix="memory-")
STATE = os.path.join(WORK, "state", "service-accounts.json")
DAY = 25 * 3600


def engine(name, memory=True):
    settings = {"service_account_memory": {"enabled": True, "state_file": STATE}} if memory else {}
    return Engine({"identity_monitor": settings}, name=name)


def act(e, action, address, account=ACCOUNT):
    return e.send({"source": "lab", "summary": "service account", "type": "service_account_activity", "source_ip": address,
                   "details": {"account_id": account, "action": action, "resource": "store"}})


def told(e, *events):
    """The types of the alerts about events, after the engine had time for them."""
    time.sleep(3)
    return sorted(a["type"] for event in events for a in e.alerts_for(event, "identity_monitor"))


def read():
    with open(STATE, "rb") as f:
        return f.read()


def sealed(data):
    with open(STATE + ".key") as f:
        key = bytes.fromhex(f.read().strip())
    seal, _, body = data.partition(b"\n")
    return hmac.compare_digest(seal.decode(), hmac.new(key, body, hashlib.sha256).hexdigest())


def put_clock(seconds):
    sh("date", "-s", f"@{int(time.time()) + seconds}")


def learn_for_a_day():
    """Two engines, one with the memory and one without, see the same day."""
    with engine("first") as e, engine("without", memory=False) as plain:
        for each in (e, plain):
            for action in ("read", "write"):
                act(each, action, OFFICE)
        time.sleep(2)
        put_clock(DAY)
        events = [(each, act(each, "read", OFFICE)) for each in (e, plain)]
        for each, event in events:
            check(f"{ROW} {each.name} usual work", not told(each, event), "no alert")
    data = read()
    check(f"{ROW} file", sealed(data) and ACCOUNT.encode() not in data and OFFICE.encode() in data, f"{len(data)} bytes, its seal is right, and it names the address but not the account")
    modes = [oct(stat.S_IMODE(os.stat(p).st_mode)) for p in (STATE, STATE + ".key")]
    check(f"{ROW} rights", modes == ["0o600", "0o600"], f"rights of the file and its key: {modes}")


def after_restart():
    with engine("second") as e, engine("without", memory=False) as plain:
        check(f"{ROW} ordinary restart", not e.alerts("identity_monitor", LOST), "no alert about the file")
        usual = act(e, "read", OFFICE), act(e, "write", OFFICE)
        check(f"{ROW} known after the restart", not told(e, *usual), "the usual actions raise nothing")
        new, place = act(e, "delete_all", OFFICE), act(e, "read", STRANGE)
        check(f"{ROW} new action", told(e, new) == ["unusual_svc_activity"], str(told(e, new)))
        check(f"{ROW} new address", told(e, place) == ["svc_unusual_ip"], str(told(e, place)))
        again = act(e, "delete_all", OFFICE)
        check(f"{ROW} told once a day", not told(e, again), "the same action raises nothing more")
        other = act(e, "delete_all", OFFICE, "robot-new")
        check(f"{ROW} new account", not told(e, other), "an account on its first day raises nothing")
        act(plain, "read", OFFICE)
        unseen = act(plain, "delete_all", OFFICE)
        check(f"{ROW} without the setting", not told(plain, unseen), "the engine without a memory learns again and misses it, as the guide says")
    with engine("third") as e:
        check(f"{ROW} told once a day over a restart", not told(e, act(e, "delete_all", OFFICE)), "the alert of today is remembered too")


def killed():
    """A crash leaves the last file whole."""
    before = read()
    e = engine("killed")
    e.start()
    act(e, "read", OFFICE)
    os.kill(e.proc.pid, signal.SIGKILL)
    e.proc.wait(10)
    with engine("after the crash") as e:
        check(f"{ROW} crash", sealed(before) and not e.alerts("identity_monitor", LOST) and told(e, act(e, "burn", OFFICE)) == ["unusual_svc_activity"], "the file is used after a kill, and nothing is reported as lost")


def wrong_files():
    good, key = read(), open(STATE + ".key").read()
    body = json.loads(good.partition(b"\n")[2])
    for record in body["accounts"].values():
        record["actions"] = sorted(record.get("actions", []) + ["steal"])
    changed = json.dumps(body).encode()
    old_key = key.encode()
    cases = {  # file, key; None: removed
        "an action was added": (good.partition(b"\n")[0] + b"\n" + changed, old_key),
        "sealed with another key": (hmac.new(b"x" * 32, changed, hashlib.sha256).hexdigest().encode() + b"\n" + changed, old_key),
        "no seal": (changed, old_key),
        "one letter": (good[:200] + (b"1" if good[200:201] != b"1" else b"2") + good[201:], old_key),
        "cut": (good[:len(good) // 2], old_key),
        "empty": (b"", old_key),
        "noise": (os.urandom(5000), old_key),
        "key removed": (good, None),
        "key damaged": (good, b"zz" + old_key[2:]),
        "file removed": (None, old_key),
    }
    for name, (data, secret) in cases.items():
        for path, text in ((STATE, data), (STATE + ".key", secret)):
            if os.path.exists(path):
                os.remove(path)
            if text is not None:
                with open(path, "wb") as f:
                    f.write(text)
        with engine("wrong") as e:
            alerts = wait(lambda: e.alerts("identity_monitor", LOST), 20)
            right = len(alerts) == 1 and alerts[0]["severity"] == "HIGH"
            quiet = told(e, act(e, "steal", OFFICE))  # it learns again: no alert, but the High one was told
            check(f"{ROW} {name}", right and not quiet, f"{len(alerts)} alert(s): {alerts[0]['description'][:260] if alerts else ''}")
        if data is not None:
            check(f"{ROW} {name}: kept", read() == data, "the engine left the wrong file as it was")
        else:
            check(f"{ROW} {name}: new", sealed(read()), "the engine began a new file")
    os.remove(STATE)
    os.remove(STATE + ".key")
    with engine("fresh") as e:
        time.sleep(3)
        check(f"{ROW} both files removed", not e.alerts("identity_monitor", LOST), "a start from nothing is no alert")
    for path, data in ((STATE, good), (STATE + ".key", old_key)):
        with open(path, "wb") as f:
            f.write(data)
    with engine("put back") as e:
        check(f"{ROW} right file put back", not e.alerts("identity_monitor", LOST) and told(e, act(e, "steal", OFFICE)) == ["unusual_svc_activity"], "the old knowledge is there again")


def main():
    sh("timedatectl", "set-ntp", "false")
    sh("systemctl", "stop", "chrony", "systemd-timesyncd", check_exit=False)
    try:
        learn_for_a_day()
        after_restart()
        killed()
        wrong_files()
    finally:
        put_clock(-DAY)
        subprocess.run(["timedatectl", "set-ntp", "true"], capture_output=True)
    shutil.rmtree(WORK, ignore_errors=True)


run_row(ROW, main)
