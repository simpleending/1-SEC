"""A real block in the real macOS packet filter.

Usage (as root, on a CI runner): firewall_macos.py ./1sec

macOS has no network namespaces. A pair of feth interfaces is a real cable:
this script is the other computer at its far end. It writes TCP packets on
feth1 (BPF), the system receives them on feth0, pf filters them, and the
answer, if any, comes back on the cable.

The engine has no sign-in reader for macOS, so an application reports the
failed sign-ins through the API.
"""
import fcntl
import os
import random
import select
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path

from lib import Engine, check, finish, folder, new_key, note, part, rc, send, sh, wait_for

KEY = new_key()
HERE, THERE = "203.0.113.1", "203.0.113.2"
FRIEND_HERE, FRIEND = "198.51.100.1", "198.51.100.2"
PF_RULE = "table <1sec_blocked> persist\nblock drop in quick from <1sec_blocked>\n"


def mac(interface):
    for line in sh("ifconfig", interface).stdout.splitlines():
        if line.strip().startswith("ether "):
            return bytes.fromhex(line.split()[1].replace(":", ""))
    raise RuntimeError(f"{interface} has no hardware address")


def cable():
    sh("ifconfig", "feth0", "create")
    sh("ifconfig", "feth1", "create")
    sh("ifconfig", "feth0", "peer", "feth1")
    sh("ifconfig", "feth0", "inet", HERE, "netmask", "255.255.255.0", "up")
    sh("ifconfig", "feth0", "inet", FRIEND_HERE, "netmask", "255.255.255.0", "alias")
    sh("ifconfig", "feth1", "up")
    for address in (THERE, FRIEND):
        sh("arp", "-s", address, ":".join(f"{b:02x}" for b in mac("feth1")), "ifscope", "feth0")


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(src, dst, sport, seq, ack, flags, payload=b""):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = struct.pack("!HHIIBBHHH", sport, 8088, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    tcp = tcp[:16] + struct.pack("!H", checksum(a + b + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), random.getrandbits(16), 0x4000, 64, 6, 0, a, b)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return mac("feth0") + mac("feth1") + b"\x08\x00" + ip + tcp


class Cable:
    def __init__(self):
        for number in range(256):
            try:
                self.fd = os.open(f"/dev/bpf{number}", os.O_RDWR)
                break
            except OSError:
                continue
        fcntl.ioctl(self.fd, 0x8020426C, struct.pack("16s16x", b"feth1"))  # BIOCSETIF
        for request, value in ((0x80044270, 1), (0x80044275, 1), (0x80044277, 0)):  # immediate, whole frames, not ours
            fcntl.ioctl(self.fd, request, struct.pack("I", value))
        self.size = struct.unpack("I", fcntl.ioctl(self.fd, 0x40044266, b"\0" * 4))[0]  # BIOCGBLEN

    def receive(self, seconds):
        if not select.select([self.fd], [], [], seconds)[0]:
            return
        data, at = os.read(self.fd, self.size), 0
        while at + 18 <= len(data):
            captured, _, header = struct.unpack_from("IIH", data, at + 8)
            yield data[at + header:at + header + captured]
            at += (header + captured + 3) & ~3

    def close(self):
        os.close(self.fd)


def reach(source=THERE):
    """True when the other computer can fetch a page from the web server here."""
    destination = HERE if source == THERE else FRIEND_HERE
    wire, sport, seq = Cable(), random.randint(20000, 60000), random.getrandbits(31)
    try:
        os.write(wire.fd, frame(source, destination, sport, seq, 0, 0x02))
        end, asked, page, resent = time.monotonic() + 4, False, b"", time.monotonic() + 1
        while time.monotonic() < end:
            if not asked and time.monotonic() > resent:
                os.write(wire.fd, frame(source, destination, sport, seq, 0, 0x02))
                resent += 1
            for packet in wire.receive(0.3):
                if len(packet) < 54 or packet[12:14] != b"\x08\x00" or packet[23] != 6:
                    continue
                start = 14 + (packet[14] & 15) * 4
                from_port, to_port, their_seq, _, offset, flags = struct.unpack_from("!HHIIBB", packet, start)
                if (from_port, to_port) != (8088, sport):
                    continue
                total = struct.unpack_from("!H", packet, 16)[0]
                page += packet[start + (offset >> 4) * 4:14 + total]
                if flags & 0x12 == 0x12 and not asked:
                    os.write(wire.fd, frame(source, destination, sport, seq + 1, their_seq + 1, 0x18,
                                            b"GET / HTTP/1.0\r\n\r\n"))
                    asked = True
                if b"200 OK" in page:
                    return True
        return False
    finally:
        wire.close()


def table():
    done = sh("pfctl", "-t", "1sec_blocked", "-T", "show", ok=False)
    return done.stdout.split()


def settings(duration="1h", dry_run=False):
    return f"""bus:
  data_dir: "./data/nats"
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: lax  # observes only, so the block below is the only one and its duration counts
  global_allow_list: ["{FRIEND}"]
  policies:
    auth_fortress:
      enabled: true
      min_severity: HIGH
      cooldown_seconds: 300
      max_actions_per_min: 10
      actions:
        - action: block_ip
          min_severity: HIGH
          params:
            duration: "{duration}"
"""


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def guess(address):
    for _ in range(15):
        send(KEY, "auth_failure", "wrong password", {"username": "rtguess", "method": "password"}, source_ip=address)


def blocks(engine, address, status="SUCCESS"):
    return [r for r in engine.history()
            if r["action"] == "block_ip" and r["target"] == address and r["status"] == status]


def main():
    with part("C06 macOS setup"):
        cable()
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen(["python3", "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        note(sh("sw_vers").stdout.replace("\n", " ") + sh("uname", "-m").stdout)
        note("pf before: " + sh("pfctl", "-s", "info", ok=False).stdout.split("\n")[0])
        before = wait_for(lambda: reach(THERE), 30), wait_for(lambda: reach(FRIEND), 10)
        check("WALK-B macOS before", all(before), f"both other addresses fetch the page over the cable: {before}")

    with part("C06 macOS pf not set up"):
        shown = rc("pfctl", "-sr") == 0 and "1sec_blocked" in sh("pfctl", "-sr").stdout
        engine = engine_for("no-rule")
        guess(THERE)
        failed = wait_for(lambda: blocks(engine, THERE, "FAILED"), 30)
        check("C06 macOS honest without pf rule", not shown and failed and not blocks(engine, THERE) and reach(),
              f"no pf rule for the table: record {[(r['status'], r.get('error')) for r in (failed or [])]}, traffic flows")

    conf = Path("/etc/pf.conf")
    with part("C06 macOS pf set up as documented"):
        shutil.copy(conf, "/tmp/pf.conf.before")
        conf.write_text(conf.read_text() + PF_RULE)
        sh("pfctl", "-f", "/etc/pf.conf")
        sh("pfctl", "-E", ok=False)
        rules = sh("pfctl", "-sr").stdout
        check("C06 macOS pf ready", "1sec_blocked" in rules and "Status: Enabled" in sh("pfctl", "-s", "info").stdout
              and reach(), "pf is enabled with the documented rule, and traffic still flows")

    with part("C06 macOS block"):
        engine = engine_for("block")
        guess(THERE)
        wait_for(lambda: THERE in table(), 30)
        check("C06 macOS rule", THERE in table(), f"pfctl -t 1sec_blocked -T show: {table()}")
        stopped, friend = not reach(), reach(FRIEND)
        check("WALK-B macOS blocked", stopped and friend, f"blocked address stopped={stopped}, other address still served={friend}")
        done = blocks(engine, THERE)
        check("TRACE-09 macOS record", done and done[0].get("effect") == "rule_present",
              f"history: {[(r['status'], r.get('effect'), r['details']) for r in done]}")
        undo = engine.cli("enforce", "undo", THERE, ok=False)
        check("RISK-01 macOS undo", undo.returncode == 0 and THERE not in table() and reach(),
              f"undo exit {undo.returncode}, table {table()}, traffic flows again={reach()}: {(undo.stdout + undo.stderr).strip()}")

    with part("C06 macOS allow list and dry_run"):
        engine = engine_for("allow")
        guess(FRIEND)
        wait_for(lambda: engine.alerts(), 20)
        time.sleep(3)
        check("C06 macOS allow list", engine.alerts() and FRIEND not in table() and not blocks(engine, FRIEND) and reach(FRIEND),
              f"allow-listed address guessed: {len(engine.alerts())} alerts, table {table()}, served={reach(FRIEND)}")
        engine.stop()
        engine = engine_for("dry", dry_run=True)
        guess(THERE)
        shown = wait_for(lambda: blocks(engine, THERE, "DRY_RUN"), 30)
        check("C06 macOS dry_run", shown and THERE not in table() and reach(),
              f"DRY_RUN records={len(shown or [])}, table {table()}, served={reach()}")

    with part("RISK-01 macOS expiry after kill -9"):
        engine = engine_for("expiry", duration="45s")
        guess(THERE)
        placed = wait_for(lambda: THERE in table(), 30)
        stopped = not reach()
        engine.kill9()
        engine.start()
        gone = wait_for(lambda: THERE not in table(), 75)
        check("RISK-01 macOS expiry", placed and stopped and gone and reach(),
              f"45s block placed={bool(placed)}, stopped={stopped}, engine killed and restarted, table after expiry {table()}, served={reach()}")

    finish()


if __name__ == "__main__":
    main()
