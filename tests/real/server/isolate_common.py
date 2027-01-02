"""1sec isolate on the runner itself. It loses GitHub meanwhile, so everything here
works without the network, and an independent timer opens it again in any case.

The truth is what curl, DNS and open connections reach outside, and what the
firewall itself says.
"""
import concurrent.futures
import contextlib
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time

from lib import EXE, check, folder, note, sh

KEPT, LOGS = "1.1.1.1", "8.8.8.8"  # public resolvers, which also answer with HTTPS
NULL = "NUL" if os.name == "nt" else "/dev/null"
HOME = folder("isolate")
GITHUB = socket.gethostbyname("github.com")


def settings(management, **change):
    """Settings file with these management addresses. Port 443 of LOGS plays the log server."""
    path = HOME / "1sec.yaml"
    isolate = {"allowed": True, "management": management}
    path.write_text(json.dumps({
        "enforcement": {"enabled": True, "dry_run": False, "preset": "lax", "isolate": isolate, **change},
        "alerts": {"outputs": [{"name": "logs", "type": "syslog", "address": LOGS + ":443", "protocol": "tcp", "format": "json"}]}}), "utf-8")
    return path


def cli(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ONESEC_")}
    done = sh(EXE, "isolate", *args, "--config", HOME / "1sec.yaml", ok=False, timeout=300, cwd=HOME, env=dict(env, NO_COLOR="1"))
    text = done.stdout + done.stderr
    print(f"{time.strftime('%H:%M:%S')} $ 1sec isolate {' '.join(args)}: exit {done.returncode}\n" + "\n".join("    " + line for line in text.strip().splitlines()), flush=True)
    return done.returncode, text


def https(address, host=None):
    url = ["--resolve", f"{host}:443:{address}", f"https://{host}/"] if host else [f"https://{address}/"]
    return sh("curl", "-s", "-k", "-o", NULL, "-m", "6", *url, ok=False).returncode == 0


def dns(server):
    """Real questions over UDP, where one can get lost."""
    return any(ask(server) for _ in range(3))


def ask(server):
    number = random.getrandbits(16)
    question = struct.pack("!6H", number, 0x0100, 1, 0, 0, 0) + b"\x06github\x03com\x00\x00\x01\x00\x01"
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
        s.settimeout(3)
        try:
            s.sendto(question, (server, 53))
            return s.recv(2048)[:2] == question[:2]
        except OSError:
            return False


# The first one that this machine reaches, because not every network lets through to all.
STRANGER = next((a for a in ("9.9.9.9", "149.112.112.112", "208.67.222.222", "94.140.14.14") if https(a) and dns(a)), "9.9.9.9")


def own_address():
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
        s.connect((KEPT, 9))  # sends nothing
        return loopback(s.getsockname()[0])


def loopback(address="127.0.0.1"):
    with contextlib.closing(socket.create_server((address, 0))) as s:
        with contextlib.closing(socket.create_connection(s.getsockname(), 4)) as c:
            c.sendall(b"ok")
            return s.accept()[0].recv(2) == b"ok"


OUTSIDE = {"kept address": lambda: https(KEPT), "log server, its port": lambda: https(LOGS), "log server, DNS": lambda: dns(LOGS),
           "stranger": lambda: https(STRANGER), "stranger, DNS": lambda: dns(STRANGER), "GitHub": lambda: https(GITHUB, "github.com"),
           "loopback": loopback, "its own address": own_address}


def reached(more):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        tries = {what: pool.submit(how) for what, how in {**OUTSIDE, **more}.items()}
        return sorted(what for what, t in tries.items() if t.result())


class Held:
    """An open connection to a web server, which answers each question on it."""

    def __init__(self, address, host):
        self.s = socket.create_connection((address, 80), 8)
        self.ask = f"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()

    def alive(self):
        self.s.settimeout(6)
        try:
            self.s.sendall(self.ask)
            return self.s.recv(4096).startswith(b"HTTP/")
        except OSError:
            return False


def safety(command, seconds=720):
    """A process of its own opens the network again, whatever happens to this one."""
    script = f"import subprocess, time; time.sleep({seconds}); [subprocess.run(c) for c in {command!r}]"
    more = {"creationflags": 0x00000008 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
    subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **more)


def check_reached(row, more, expected):
    seen = reached(more)
    return check(row, seen == sorted(expected), f"reached: {seen}; expected {sorted(expected)}")


def short_one(row, more, open_during, rules, ours):
    """One minute, ended by "1sec isolate end". rules() is the firewall of the owner, ours() says if rules of 1-SEC are there."""
    everything = [*OUTSIDE, *more]
    check_reached(f"{row} before", more, everything)
    before = rules()
    held, friend = Held(GITHUB, "github.com"), Held(KEPT, KEPT)
    check(f"{row} held connections", held.alive() and friend.alive(), "two open connections answer")
    code, text = cli("--for", "1h")
    check(f"{row} plan only", code == 0 and "Add --yes" in text and rules() == before and not ours(), "without --yes nothing changes")
    code, text = cli("--for", "1h", "--yes")
    began = time.monotonic()
    check(f"{row} start", code == 0 and "This computer is isolated until" in text and ours(), f"exit {code}, rules in the firewall: {ours()}")
    check_reached(f"{row} during", more, open_during)
    alive, kept = held.alive(), friend.alive()
    check(f"{row} open connections", not alive and kept, f"the one to GitHub still answers: {alive}, the one to the kept address: {kept}")
    code, text = cli("status")
    check(f"{row} status", code == 0 and "is isolated until" in text, f"exit {code}")
    code, text = cli("--for", "2h", "--yes")
    check(f"{row} second one", code == 1 and "isolated already" in text, f"exit {code}")
    time.sleep(max(0, began + 60 - time.monotonic()))
    check_reached(f"{row} after a minute", more, open_during)
    code, text = cli("end")
    after = rules()
    check(f"{row} end", code == 0 and not ours() and after == before, f"exit {code}, rules of 1-SEC left: {ours()}, all others as before: {after == before}")
    differ(before, after)
    check_reached(f"{row} after the end", more, everything)


def differ(before, after):
    for sign, some, other in (("-", before, after), ("+", after, before)):
        for line in [x for x in some.splitlines() if x not in set(other.splitlines())][:10]:
            note(f"{sign} {line[:300]}")


def five_minutes(row, more, open_during, rules, ours, running):
    """The system itself must end it. running() tells if a 1sec process runs."""
    everything = [*OUTSIDE, *more]
    before = rules()
    code, text = cli("--for", "5m", "--at-machine", "--yes")
    began = time.monotonic()
    check(f"{row} start", code == 0 and ours() and not running(), f"exit {code}, 1sec runs: {running()}")
    check_reached(f"{row} during", more, open_during)
    time.sleep(max(0, began + 270 - time.monotonic()))
    check_reached(f"{row} shortly before the time", more, open_during)
    opened = None
    while not opened and time.monotonic() < began + 400:
        if https(STRANGER):
            opened = time.monotonic() - began
    check(f"{row} ends by itself", opened and 280 < opened < 330 and not running(), f"the stranger is reached after {opened and round(opened)} seconds, 1sec runs: {running()}")
    check_reached(f"{row} after the time", more, everything)
    code, text = cli("status")
    check(f"{row} status after the time", code == 0 and "is not isolated" in text and not ours(), f"exit {code}, rules of 1-SEC left: {ours()}")
    code, text = cli("end")
    after = rules()
    check(f"{row} tidy", code == 0 and after == before, f"end removes the rest: exit {code}, all as before: {after == before}")
    differ(before, after)
