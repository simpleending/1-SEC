"""1sec isolate on a real Linux kernel: who can still reach whom.

Usage, as root on a throwaway machine: isolate_linux.py long|trial nft|iptables|legacy

Network namespaces play the computers: the target, a management computer, a
stranger, a log server, and a guest that uses the target as its router. All are
on one network with IPv4 and IPv6. The truth comes from curl, dig, ping and open
sockets in these namespaces, and from nft and iptables-save.
"""
import concurrent.futures
import contextlib
import difflib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from lib import BIN, check, run_row, sh, wait
from out_common import Source

PART, FIREWALL = sys.argv[1], sys.argv[2]
ROW = f"isolate {PART} ({FIREWALL})"
NFT = "/usr/local/sbin/nft-truth"  # 1-SEC looks only in the folders of the system
V4 = {"target": "198.51.100.1", "mgmt": "198.51.100.10", "stranger": "198.51.100.20", "logs": "198.51.100.30"}
V6 = {name: f"2001:db8:1::{address.rsplit('.')[-1]}" for name, address in V4.items()}
# Beside the range 198.51.100.8/29 of the settings, and its two ends.
BELOW, FIRST, LAST, ABOVE = "198.51.100.7", "198.51.100.8", "198.51.100.15", "198.51.100.16"
GUEST4, GUEST6 = "192.0.2.2", "2001:db8:2::2"
WEB, ECHO, LOGS, CLOSED_BY_OWNER = 8088, 7000, 6514, 9999
RECORD = "/run/1sec-isolate/isolation.json"
WORK = tempfile.mkdtemp(prefix="isolate-")
os.chmod(WORK, 0o755)
received = []


# --- the network, from outside

def inside(ns, *command):
    return ("ip", "netns", "exec", ns, *command)


def build_network():
    sh("ip", "netns", "add", "switch")
    sh(*inside("switch", "ip", "link", "add", "br0", "type", "bridge"))
    sh(*inside("switch", "ip", "link", "set", "br0", "up"))
    for name in V4:
        sh("ip", "netns", "add", name)
        sh("ip", "link", "add", "eth0", "netns", name, "type", "veth", "peer", "name", f"to-{name}", "netns", "switch")
        sh(*inside("switch", "ip", "link", "set", f"to-{name}", "master", "br0", "up"))
        sh(*inside(name, "ip", "addr", "add", f"{V4[name]}/24", "dev", "eth0"))
        sh(*inside(name, "ip", "addr", "add", f"{V6[name]}/64", "dev", "eth0", "nodad"))
        sh(*inside(name, "ip", "link", "set", "eth0", "up"))
        sh(*inside(name, "ip", "link", "set", "lo", "up"))
    for address in (BELOW, ABOVE):
        sh(*inside("stranger", "ip", "addr", "add", f"{address}/24", "dev", "eth0"))
    for address in (FIRST, LAST):
        sh(*inside("mgmt", "ip", "addr", "add", f"{address}/24", "dev", "eth0"))
    sh("ip", "netns", "add", "guest")
    sh("ip", "link", "add", "eth0", "netns", "guest", "type", "veth", "peer", "name", "eth1", "netns", "target")
    for ns, device, last in (("guest", "eth0", 2), ("target", "eth1", 1)):
        sh(*inside(ns, "ip", "addr", "add", f"192.0.2.{last}/24", "dev", device))
        sh(*inside(ns, "ip", "addr", "add", f"2001:db8:2::{last}/64", "dev", device, "nodad"))
        sh(*inside(ns, "ip", "link", "set", device, "up"))
        sh(*inside(ns, "ip", "link", "set", "lo", "up"))
    sh(*inside("target", "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"))
    sh(*inside("guest", "ip", "route", "add", "default", "via", "192.0.2.1"))
    sh(*inside("guest", "ip", "-6", "route", "add", "default", "via", "2001:db8:2::1"))
    for name in ("mgmt", "stranger"):
        sh(*inside(name, "ip", "route", "add", "192.0.2.0/24", "via", V4["target"]))
        sh(*inside(name, "ip", "-6", "route", "add", "2001:db8:2::/64", "via", V6["target"]))
    os.makedirs("/etc/netns/target", exist_ok=True)
    with open("/etc/netns/target/resolv.conf", "w") as f:
        f.write(f"nameserver {V4['stranger']}\noptions timeout:1 attempts:1\n")


def choose_firewall():
    shutil.copy2("/usr/sbin/nft", NFT)
    if FIREWALL == "nft":
        return
    os.remove("/usr/sbin/nft")
    if FIREWALL == "legacy":
        for tool in ("iptables", "ip6tables"):
            sh("update-alternatives", "--set", tool, f"/usr/sbin/{tool}-legacy")


# --- the computers on it, from inside the target

def socket_in(ns, family=socket.AF_INET, kind=socket.SOCK_STREAM):
    """A socket stays in the namespace of the thread that made it."""
    def make():
        if ns != "target":
            with open(f"/run/netns/{ns}") as f:
                os.setns(f.fileno(), os.CLONE_NEWNET)
        return socket.socket(family, kind)
    with concurrent.futures.ThreadPoolExecutor(1) as alone:
        return alone.submit(make).result()


def serve(ns, port, answer):
    listener = socket_in(ns, socket.AF_INET6)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    listener.bind(("::", port))
    listener.listen(64)

    def one(connection):
        with connection, contextlib.suppress(OSError):
            answer(connection)

    def loop():
        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def web(connection):
    connection.recv(4096)
    connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")


def echo(connection):
    while data := connection.recv(4096):
        connection.sendall(data)


def log_server(connection):
    while data := connection.recv(65536):
        received.append(data)


def dhcp_server():
    s = socket_in("stranger", kind=socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 67))
    while True:
        data, who = s.recvfrom(2048)
        s.sendto(b"lease for " + data, who)


def start_computers():
    for ns in (*V4, "guest"):
        serve(ns, WEB, web)
    for ns in ("target", "stranger"):
        serve(ns, ECHO, echo)
    serve("target", CLOSED_BY_OWNER, web)
    serve("logs", LOGS, log_server)
    threading.Thread(target=dhcp_server, daemon=True).start()
    subprocess.Popen(inside("stranger", "dnsmasq", "--keep-in-foreground", "--user=root", "--pid-file=", "--conf-file=/dev/null", "--no-resolv", "--no-hosts",
                            "--address=/example.test/192.0.2.99", "--bind-interfaces", f"--listen-address={V4['stranger']}"))


def owners_rules():
    """Rules of the owner. They must be the same afterwards, and still count during the isolation."""
    for tool in ("iptables", "ip6tables"):
        sh(tool, "-A", "INPUT", "-p", "tcp", "--dport", str(CLOSED_BY_OWNER), "-j", "DROP")
        sh(tool, "-A", "OUTPUT", "-p", "tcp", "--dport", "25", "-m", "comment", "--comment", "no mail from here", "-j", "REJECT")
    sh("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "192.0.2.0/24", "-d", "203.0.113.0/24", "-j", "MASQUERADE")
    if FIREWALL == "nft":
        sh(NFT, "-f", "-", input="""table inet owner {
  set friends { type ipv4_addr; flags interval; elements = { 203.0.113.0/28, 203.0.113.77 } }
  chain input { type filter hook input priority filter; policy accept; ip saddr @friends tcp dport 22 accept; tcp dport 9998 drop; }
}
""")


def rules():
    """Every rule in the kernel, without counters and comments. iptables makes an
    empty chain that accepts everything as soon as somebody uses it, and such a
    chain is no rule."""
    text = sh(NFT, "-s", "-a", "list", "ruleset").stdout if FIREWALL != "legacy" else ""
    for tool in ("iptables-save", "ip6tables-save"):
        saved = sh(tool).stdout
        text += re.sub(r"\[\d+:\d+\]", "", "".join(line + "\n" for line in saved.splitlines() if not line.startswith("#")))
    text = re.sub(r"\n?\tchain \w+ \{[^\n]*\n\t\ttype filter hook \w+ priority filter; policy accept;\n\t\}\n", "", text)
    for chain in re.findall(r"^:(\w+) ACCEPT", text, re.M):
        if f"-A {chain} " not in text:
            text = re.sub(rf"^:{chain} ACCEPT.*\n", "", text, flags=re.M)
    return text


def as_before(before):
    now = rules()
    if now != before:
        print("\n".join(difflib.unified_diff(before.splitlines(), now.splitlines(), "before", "now", lineterm="", n=1)), flush=True)
    return now == before


def curl(ns, url, *more):
    command = ("curl", "-s", "-f", "-g", "-o", "/dev/null", "-m", "4", *more, url)
    return sh(*(command if ns == "target" else inside(ns, *command)), check_exit=False).returncode == 0


def page(address, port=WEB):
    return f"http://[{address}]:{port}/" if ":" in address else f"http://{address}:{port}/"


def dns():
    done = sh("dig", "+short", "+time=2", "+tries=1", "@" + V4["stranger"], "www.example.test", check_exit=False)
    return done.returncode == 0 and "192.0.2.99" in done.stdout


def dhcp():
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
        s.bind((V4["target"], 68))
        s.settimeout(3)
        try:
            s.sendto(b"target", (V4["stranger"], 67))
            return s.recv(100) == b"lease for target"
        except OSError:
            return False


def ping(ns, address):
    command = ("ping", "-c", "2", "-i", "0.3", "-W", "2", address)
    return sh(*(command if ns == "target" else inside(ns, *command)), check_exit=False).returncode == 0


# what -> (how it is tried, open during the isolation)
WAYS = {
    "management to target, IPv4": (lambda: curl("mgmt", page(V4["target"])), True),
    "management to target, IPv6": (lambda: curl("mgmt", page(V6["target"])), True),
    "target to management, IPv4": (lambda: curl("target", page(V4["mgmt"])), True),
    "target to management, IPv6": (lambda: curl("target", page(V6["mgmt"])), True),
    "first address of the range": (lambda: curl("mgmt", page(V4["target"]), "--interface", FIRST), True),
    "last address of the range": (lambda: curl("mgmt", page(V4["target"]), "--interface", LAST), True),
    "ping from management, IPv4": (lambda: ping("mgmt", V4["target"]), True),
    "ping from management, IPv6": (lambda: ping("mgmt", V6["target"]), True),
    "target to itself, 127.0.0.1": (lambda: curl("target", page("127.0.0.1")), True),
    "target to itself, ::1": (lambda: curl("target", page("::1")), True),
    "target to its own address": (lambda: curl("target", page(V4["target"])), True),
    "target to the log server, its port": (lambda: logs_port(), True),
    "DHCP": (dhcp, True),
    "guest through the target to management, IPv4": (lambda: curl("guest", page(V4["mgmt"])), True),
    "guest through the target to management, IPv6": (lambda: curl("guest", page(V6["mgmt"])), True),
    "stranger to target, IPv4": (lambda: curl("stranger", page(V4["target"])), False),
    "stranger to target, IPv6": (lambda: curl("stranger", page(V6["target"])), False),
    "target to stranger, IPv4": (lambda: curl("target", page(V4["stranger"])), False),
    "target to stranger, IPv6": (lambda: curl("target", page(V6["stranger"])), False),
    "address below the range": (lambda: curl("stranger", page(V4["target"]), "--interface", BELOW), False),
    "address above the range": (lambda: curl("stranger", page(V4["target"]), "--interface", ABOVE), False),
    "ping from the stranger, IPv4": (lambda: ping("stranger", V4["target"]), False),
    "ping from the stranger, IPv6": (lambda: ping("stranger", V6["target"]), False),
    "target to the log server, another port": (lambda: curl("target", page(V4["logs"])), False),
    "log server to target": (lambda: curl("logs", page(V4["target"])), False),
    "DNS at the stranger": (dns, False),
    "guest through the target to the stranger, IPv4": (lambda: curl("guest", page(V4["stranger"])), False),
    "guest through the target to the stranger, IPv6": (lambda: curl("guest", page(V6["stranger"])), False),
    "stranger through the target to the guest": (lambda: curl("stranger", page(GUEST4)), False),
}


def logs_port():
    with contextlib.suppress(OSError), socket.create_connection((V4["logs"], LOGS), 3):
        return True
    return False


def ways():
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        tries = {what: pool.submit(how) for what, (how, _) in WAYS.items()}
        owner = pool.submit(curl, "mgmt", page(V4["target"], CLOSED_BY_OWNER))
        return {what: t.result() for what, t in tries.items()}, owner.result()


def check_open(row):
    seen, owner = ways()
    shut = [what for what, ok in seen.items() if not ok]
    check(f"{ROW} {row}", not shut and not owner, f"{len(seen) - len(shut)} of {len(seen)} ways work, closed: {shut}; the port that the owner closed answers={owner}")


def check_closed(row):
    seen, owner = ways()
    wrong = [f"{what}: {'open' if ok else 'closed'}" for what, ok in seen.items() if ok != WAYS[what][1]]
    check(f"{ROW} {row}", not wrong and not owner, f"{sum(seen.values())} ways open, {len(seen) - sum(seen.values())} closed, "
          f"not as expected: {wrong}; the port that the owner closed answers={owner}")


def strangers():
    return curl("stranger", page(V4["target"])), curl("stranger", page(V6["target"]))


class Held:
    """A TCP connection that stays open."""

    def __init__(self, ns, address):
        self.s = socket_in(ns)
        self.s.settimeout(5)
        self.s.connect((address, ECHO))

    def alive(self):
        token = os.urandom(8).hex().encode()
        try:
            self.s.sendall(token)
            got = b""
            while token not in got:
                more = self.s.recv(100)
                if not more:
                    return False
                got += more
            return True
        except OSError:
            return False


# --- 1-SEC

def start_sshd():
    os.makedirs("/run/sshd", exist_ok=True)
    for name in ("host", "user"):
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{WORK}/{name}")
    shutil.copy(f"{WORK}/user.pub", f"{WORK}/keys")
    with open(f"{WORK}/sshd_config", "w") as f:
        f.write(f"Port 2222\nHostKey {WORK}/host\nPidFile {WORK}/sshd.pid\nPermitRootLogin yes\nPasswordAuthentication no\n"
                f"AuthorizedKeysFile {WORK}/keys\nStrictModes no\nUsePAM no\n")
    sh("/usr/sbin/sshd", "-f", f"{WORK}/sshd_config")


def ssh(ns, command, *options, address=V4["target"]):
    return inside(ns, "ssh", "-i", f"{WORK}/user", "-p", "2222", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                  "-o", "LogLevel=ERROR", *options, f"root@{address}", command)


def show(done):
    print("\n".join("    " + line for line in (done.stdout + done.stderr).strip().splitlines()), flush=True)
    return done.returncode, done.stdout + done.stderr


def one(*args, engine):
    print(f"$ 1sec {' '.join(args)}", flush=True)
    return show(sh(BIN, *args, "--config", engine.path, check_exit=False, env=engine.env(), cwd=engine.folder))


def over_ssh(ns, *args, engine, address=V4["target"]):
    command = f"cd / && sudo {BIN} {' '.join(args)} --config {engine.path}"
    print(f"{ns}$ ssh target {command}", flush=True)
    return show(sh(*ssh(ns, command, address=address), check_exit=False))


def make_engine():
    engine = Source(os.path.join(WORK, "engine"), [{"name": "logs", "type": "syslog", "address": f"{V4['logs']}:{LOGS}", "protocol": "tcp", "format": "json"}])
    engine.config["alerts"]["alive_url"] = "https://monitor.example.test/ping"
    engine.config["enforcement"] = {"enabled": True, "dry_run": False, "preset": "lax", "isolate": {
        "allowed": True, "management": ["198.51.100.8/29", V4["mgmt"], V6["mgmt"]]}}
    engine.write_config()
    return engine


def with_setting(engine, change):
    """The same settings in a second file, with one change."""
    import copy
    import json
    other = copy.copy(engine)
    other.config = json.loads(json.dumps(engine.config))
    change(other.config["enforcement"])
    other.path = engine.path.replace(".json", "-other.json")
    other.write_config()
    return other


def refusals(engine):
    before = rules()

    def refused(row, answer, words, code=1):
        check(f"{ROW} {row}", answer[0] == code and words in answer[1] and as_before(before) and not os.path.exists(RECORD),
              f"exit {answer[0]}, says \"{words}\": {words in answer[1]}, rules unchanged: {as_before(before)}")

    refused("not allowed", one("isolate", "--yes", engine=with_setting(engine, lambda e: e.pop("isolate"))), "the settings do not allow it")
    refused("dry_run", one("isolate", "--yes", engine=with_setting(engine, lambda e: e.update(dry_run=True))), "Nothing was changed, because enforcement.dry_run is on", 0)
    plan = one("isolate", "--for", "2h", engine=engine)
    refused("plan only", plan, "Add --yes to do it", 0)
    check(f"{ROW} plan", "198.51.100.8/29, 2001:db8:1::10" in plan[1] and f"{V4['logs']}:{LOGS} (tcp)" in plan[1] and "monitor.example.test" in plan[1],
          "the plan names the management addresses, the log server, and the name that needs DNS")
    refused("too short", one("isolate", "--for", "4m", "--yes", engine=engine), "--for must be from 5m to 24h")
    refused("too long", one("isolate", "--for", "25h", "--yes", engine=engine), "--for must be from 5m to 24h")
    refused("SSH from a stranger", over_ssh("stranger", "isolate", "--yes", engine=engine), f"you work from {V4['stranger']}, which is not in")
    refused("SSH from a stranger, IPv6", over_ssh("stranger", "isolate", "--yes", engine=engine, address=V6["target"]), f"you work from {V6['stranger']}, which is not in")
    refused("--at-machine over SSH", over_ssh("mgmt", "isolate", "--at-machine", "--yes", engine=engine), "so --at-machine is not true")
    refused("SSH from management", over_ssh("mgmt", "isolate", engine=engine), "Add --yes to do it", 0)
    status = one("isolate", "status", engine=engine)
    check(f"{ROW} status before", status[0] == 0 and "is not isolated" in status[1], "status says that the computer is not isolated")


def no_1sec_runs():
    return sh("pgrep", "-x", "1sec", check_exit=False).returncode == 1


def long():
    engine = make_engine()
    check_open("before")
    refusals(engine)
    before = rules()

    engine.start()
    held = {"stranger to target": Held("stranger", V4["target"]), "target to stranger": Held("target", V4["stranger"])}
    friend = Held("mgmt", V4["target"])
    check(f"{ROW} held connections", all(h.alive() for h in held.values()) and friend.alive(), "three open TCP connections answer")
    code, text = over_ssh("mgmt", "isolate", "--for", "1h", "--yes", engine=engine)
    check(f"{ROW} start", code == 0 and "This computer is isolated until" in text, f"over SSH from management, exit {code}")
    for ns in ("target", "mgmt", "stranger"):  # the neighbors must be found again
        sh(*(("ip", "neigh", "flush", "all") if ns == "target" else inside(ns, "ip", "neigh", "flush", "all")))
    check_closed("during")
    alive = {what: h.alive() for what, h in held.items()}
    check(f"{ROW} open connections", not any(alive.values()) and friend.alive(), f"old connections still answer: {alive}, the one of management: {friend.alive()}")

    received.clear()
    engine.raise_alerts(2)
    arrived = wait(lambda: b"".join(received).count(b"Marked file") >= 2, 30)
    check(f"{ROW} alerts go out", arrived, f"{len(b''.join(received))} bytes of two alerts arrived at the log server during the isolation")
    code, text = one("isolate", "status", engine=engine)
    check(f"{ROW} status", code == 0 and "is isolated until" in text and V6["mgmt"] in text, f"exit {code}")
    now = rules()
    code, text = one("isolate", "--for", "2h", "--yes", engine=engine)
    check(f"{ROW} second one", code == 1 and "isolated already" in text and rules() == now, f"exit {code}, rules unchanged: {rules() == now}")
    code, text = one("isolate", "end", engine=engine)
    after = rules()
    check(f"{ROW} end", code == 0 and after == before and not os.path.exists(RECORD), f"exit {code}, all rules as before, byte for byte: {after == before}")
    if after != before:
        print(f"--- before\n{before}\n--- after\n{after}", flush=True)
    check_open("after the end")
    code, text = one("isolate", "end", engine=engine)
    check(f"{ROW} end again", code == 0 and as_before(before), f"without an isolation, end gives exit {code}")
    engine.stop()

    # The end by itself, with no 1sec running.
    code, text = one("isolate", "--for", "5m", "--yes", engine=engine)
    began = time.monotonic()
    check(f"{ROW} five minutes", code == 0 and no_1sec_runs() and strangers() == (False, False), f"exit {code}, no 1sec runs: {no_1sec_runs()}")
    time.sleep(max(0, began + 283 - time.monotonic()))
    check_closed("shortly before the time")
    opened = wait(lambda: any(strangers()) and time.monotonic() - began, 60, 1)
    check(f"{ROW} ends by itself", opened and 295 < opened < 312 and no_1sec_runs(), f"the stranger gets in after {opened and round(opened)} seconds, no 1sec runs: {no_1sec_runs()}")
    check_open("after the time")
    code, text = one("isolate", "status", engine=engine)
    check(f"{ROW} status after the time", code == 0 and "is not isolated" in text, f"exit {code}")
    if FIREWALL == "iptables":  # a new one over what the old one left
        code, text = one("isolate", "--for", "5m", "--yes", engine=engine)
        check_closed("again")
        code, text = one("isolate", "end", engine=engine)
        check(f"{ROW} end of the second", code == 0 and as_before(before), f"exit {code}, all rules as before: {as_before(before)}")
    else:
        engine.start()
        tidy = wait(lambda: as_before(before) and not os.path.exists(RECORD), 75, 2)
        check(f"{ROW} the engine cleans up", tidy, f"a running engine removed what was left: {tidy}")
        engine.stop()
    check_open("at the very end")


class Terminal:
    """ssh with a real terminal, and a person who reads and types."""

    def __init__(self, engine, *args):
        self.text = ""
        command = f"cd / && sudo {BIN} isolate {' '.join(args)} --config {engine.path}"
        self.process = subprocess.Popen(ssh("mgmt", command, "-tt"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        while data := os.read(self.process.stdout.fileno(), 4096):
            self.text += data.decode(errors="replace")

    def asked(self):
        return wait(lambda: "type yes to go on" in self.text, 30)

    def type(self, line):
        self.process.stdin.write(line.encode() + b"\r")
        self.process.stdin.flush()

    def done(self, seconds=30):
        code = self.process.wait(seconds)
        time.sleep(0.5)
        print("\n".join("    | " + line for line in self.text.strip().splitlines()), flush=True)
        return code


def trial():
    engine = make_engine()
    check_open("before")
    before = rules()

    t = Terminal(engine, "--for", "5m", "--yes")
    asked = t.asked()
    check_closed("during the trial")
    code, text = one("isolate", "status", engine=engine)
    check(f"{ROW} status", asked and "isolated for a trial until" in text, f"asked: {asked}")
    t.type("yes")
    code = t.done()
    status = one("isolate", "status", engine=engine)[1]
    check(f"{ROW} yes", code == 0 and "This computer is isolated until" in t.text and "for a trial" not in status, f"exit {code}")
    time.sleep(125)  # longer than the trial
    check_closed("after the trial")
    code, _ = one("isolate", "end", engine=engine)
    check(f"{ROW} end", code == 0 and as_before(before), f"exit {code}, all rules as before: {as_before(before)}")

    t = Terminal(engine, "--yes")
    t.asked()
    t.type("no")
    code = t.done()
    check(f"{ROW} no", code != 0 and "no yes came" in t.text and as_before(before), f"exit {code}, all rules as before: {as_before(before)}")
    check_open("after the no")

    t = Terminal(engine, "--yes")
    began = time.monotonic()
    asked = t.asked()
    shut = strangers() == (False, False)
    code = t.done(130)
    check(f"{ROW} silence", asked and shut and code != 0 and as_before(before), f"nobody answered: over after {round(time.monotonic() - began)} seconds, rules as before: {as_before(before)}")

    t = Terminal(engine, "--yes")
    asked = t.asked()
    began = time.monotonic()
    sh("pkill", "-KILL", "-x", "1sec")
    t.process.wait(20)
    time.sleep(90)
    shut = strangers() == (False, False)
    opened = wait(lambda: all(strangers()) and time.monotonic() - began, 60, 1)
    check(f"{ROW} killed in the trial", asked and shut and opened and opened < 130, f"still closed after 90 seconds: {shut}, open again after {opened and round(opened)}")
    code, _ = one("isolate", "end", engine=engine)
    check(f"{ROW} end after the kill", code == 0 and as_before(before), f"exit {code}, all rules as before: {as_before(before)}")
    check_open("at the very end")


def body():
    print(sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME; uname -r; iptables -V; command -v nft || echo no nft").stdout, flush=True)
    start_computers()
    start_sshd()
    owners_rules()
    wait(lambda: curl("mgmt", page(V4["target"])) and dns(), 20)
    {"long": long, "trial": trial}[PART]()


if __name__ == "__main__":
    if os.environ.get("ISOLATE_INSIDE"):
        run_row(ROW, body)
    build_network()
    choose_firewall()
    sys.exit(subprocess.run(inside("target", sys.executable, "-B", os.path.abspath(__file__), *sys.argv[1:]),
                            env=dict(os.environ, ISOLATE_INSIDE="1")).returncode)
