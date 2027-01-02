"""A small plant on a virtual cable: real Suricata and Zeek read real Modbus,
DNP3 and DHCP packets, and the engine reads their logs.

A network namespace ("plant") holds the control room, an office computer and a
stranger. The controller is a small server in this file that speaks Modbus and
DNP3. Nothing leaves the runner.

1. Ordinary reads and writes stay quiet, also after a restart. The device list
   and the learned contacts survive it. The learning time is over because the
   test moves its start back in the saved file: nobody can wait 14 days here.
   The start of the device list is moved back too, so that the office laptop, which
   gets its address from a real DHCP server, is a new device. Then another network
   card gets the same address, and the first one comes back.
2. A stranger writes 950 C with a limit of 400 C, an office computer writes, and
   the control room restarts the controller by DNP3.
3. SAMPLES, not live traffic: the logs that CISA publishes with its parsers for
   S7, CIP, BACnet, OPC UA, DNP3 and Modbus. Every line must be understood.

Not covered here: IEC 104 (no free parser), ARP and CIP from Suricata 8 (Ubuntu
has version 7), and a real controller.

Needs root on a CI runner, docker, and ONESEC_BIN, ZEEK_IMAGE and ICSNPP.
"""
import datetime
import json
import os
import signal
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

import icsnpp_samples
from lib import BIN, Engine, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test changes the network of the computer. It runs only on a CI runner.")

ROW = "PLANT"
WORK = tempfile.mkdtemp(prefix="plant-")
os.chmod(WORK, 0o755)
PLC, CONTROL_ROOM, STRANGER = "10.20.0.10", "10.20.0.20", "10.20.0.66"
GATEWAY, OFFICE = "10.77.0.1", "10.77.0.7"  # the machines of GitHub are in 10.1.0.0
LAPTOP_MAC, OTHER_MAC = "00:11:22:33:44:55", "00:11:22:33:44:66"
ICSNPP = os.path.abspath(os.environ["ICSNPP"])
SERIOUS = ("MEDIUM", "HIGH", "CRITICAL")
RUNNING = []


def plant(*args, **kw):
    return sh("ip", "netns", "exec", "plant", *args, **kw)


def background(*args):
    path = os.path.join(WORK, os.path.basename(args[0]) + ".log")
    with open(path, "ab") as out:
        RUNNING.append(subprocess.Popen(args, stdout=out, stderr=out, stdin=subprocess.DEVNULL))
    return path


def text(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def network():
    sh("ip", "netns", "add", "plant")
    sh("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "lab1")
    sh("ip", "link", "set", "lab1", "netns", "plant")
    for address in (PLC, GATEWAY):
        sh("ip", "addr", "add", address + "/16", "dev", "lab0")
    sh("ip", "link", "set", "lab0", "up")
    plant("ip", "link", "set", "lo", "up")
    plant("ip", "link", "set", "lab1", "address", LAPTOP_MAC)
    for address in (CONTROL_ROOM, STRANGER, OFFICE):
        plant("ip", "addr", "add", address + "/16", "dev", "lab1")
    plant("ip", "link", "set", "lab1", "up")
    for end, run in (("lab0", sh), ("lab1", plant)):  # packets on the cable look like those on a real one
        run("ethtool", "-K", end, "tx", "off", "rx", "off", "tso", "off", "gso", "off", "gro", "off", check_exit=False)


# The controller and its clients.

def crc(data):
    """CRC-16/DNP, low byte first."""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = value >> 1 ^ 0xA6BC if value & 1 else value >> 1
    return struct.pack("<H", ~value & 0xFFFF)


def dnp3(control, to, sender, application):
    body = b"\xc0" + application  # one piece, the first and the last
    head = struct.pack("<2sBBHH", b"\x05\x64", 5 + len(body), control, to, sender)
    return head + crc(head) + b"".join(body[i:i + 16] + crc(body[i:i + 16]) for i in range(0, len(body), 16))


def exactly(sock, size):
    data = b""
    while len(data) < size:
        more = sock.recv(size - len(data))
        if not more:
            raise EOFError
        data += more
    return data


class Modbus(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                number, _, size, unit = struct.unpack(">HHHB", exactly(self.request, 7))
                order = exactly(self.request, size - 1)
                if order[0] == 3:
                    count = struct.unpack(">H", order[3:5])[0]
                    answer = struct.pack(">BB", 3, 2 * count) + b"\x07\xd0" * count
                else:  # a write is repeated, without the values of a long one
                    answer = order[:5]
                self.request.sendall(struct.pack(">HHHB", number, 0, len(answer) + 1, unit) + answer)
        except (EOFError, OSError):
            pass


class Dnp3(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while self.request.recv(292):
                self.request.sendall(dnp3(0x44, 1, 10, b"\xc0\x81\x00\x00"))
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


CLIENT = """
import socket, sys
for attempt in range(3):
    try:
        s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 8, (sys.argv[1], 0))
        break
    except TimeoutError:  # a busy machine
        if attempt == 2:
            raise
for message in sys.argv[4:]:
    s.sendall(bytes.fromhex(message))
    if not s.recv(1000):
        sys.exit("no answer")
"""


def send(sender, port, *messages):
    plant(sys.executable, "-c", CLIENT, sender, PLC, str(port), *(m.hex() for m in messages), timeout=30)


def modbus(number, order):
    return struct.pack(">HHHB", number, 0, len(order) + 1, 1) + order


def read(number=1):
    return modbus(number, struct.pack(">BHH", 3, 0, 10))


def write(value, number=2):
    return modbus(number, struct.pack(">BHH", 6, 100, value))


def write_many(first, *values):
    return modbus(3, struct.pack(">BHHB", 16, first, len(values), 2 * len(values)) + struct.pack(f">{len(values)}H", *values))


def ordinary():
    """The control room reads, sets 200.0 C, writes a list and asks by DNP3."""
    send(CONTROL_ROOM, 502, read(), write(2000), write_many(99, 7, 2100, 40000))
    send(CONTROL_ROOM, 20000, dnp3(0xC4, 10, 1, b"\xc1\x01\x3c\x01\x06"))


# The sensors.

def suricata():
    """The file of Ubuntu with the changes that docs/network-logs.md asks for."""
    folder = os.path.join(WORK, "suricata")
    os.makedirs(folder)
    lines = text("/etc/suricata/suricata.yaml").split("\n")
    at = next(i for i, line in enumerate(lines) if line.strip() == "types:")
    lines[at + 1:at + 1] = ["        - modbus", "        - dnp3"]
    settings, rules = os.path.join(WORK, "suricata.yaml"), os.path.join(WORK, "none.rules")
    with open(settings, "w") as f:
        f.write("\n".join(lines))
    open(rules, "w").close()
    log = background("suricata", "-c", settings, "-i", "lab0", "-l", folder, "-k", "none", "-S", rules,
                     "--set", "app-layer.protocols.modbus.enabled=yes", "--set", "app-layer.protocols.dnp3.enabled=yes")
    if not wait(lambda: "Engine started" in text(os.path.join(folder, "suricata.log")), 90):
        raise RuntimeError("Suricata did not start: " + text(log)[-1500:])
    return {"type": "suricata", "log_path": os.path.join(folder, "eve.json")}


def zeek():
    folder = os.path.join(WORK, "zeek")
    os.makedirs(folder)
    with open(os.path.join(WORK, "lab.zeek"), "w") as f:
        f.write("redef LogAscii::use_json = T;\n")
    sh("docker", "run", "-d", "--name", "plant-zeek", "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
       "-v", f"{folder}:/logs", "-v", f"{WORK}/lab.zeek:/lab.zeek:ro", "-v", f"{ICSNPP}/modbus/scripts:/icsnpp/modbus:ro",
       "-v", f"{ICSNPP}/dnp3/scripts:/icsnpp/dnp3:ro", "-w", "/logs", os.environ["ZEEK_IMAGE"],
       "zeek", "-C", "-i", "lab0", "/lab.zeek", "/icsnpp/modbus", "/icsnpp/dnp3", timeout=300)

    def started():
        send(CONTROL_ROOM, 502, read())
        return os.path.exists(os.path.join(folder, "modbus_detailed.log"))

    if not wait(started, 90, 2):
        done = sh("docker", "logs", "plant-zeek", check_exit=False)
        raise RuntimeError("Zeek writes no Modbus log: " + (done.stdout + done.stderr)[-1500:])
    return {"type": "zeek", "log_path": folder}


# The engine.

def engine(name, source):
    limits = os.path.join(WORK, name + "-limits.json")
    with open(limits, "w") as f:
        json.dump({"limits": [{"device": PLC, "name": "reactor temperature", "address": 100, "scale": 0.1, "low": 0, "high": 400, "unit": "C"}]}, f)
    settings = {"device_list": True, "learn_contacts_days": 14, "setpoint_limits": limits,
                "zones": {"ot": ["10.20.0.0/16"], "office": ["10.77.0.0/16"]}}
    return Engine({"iot_shield": settings}, extra={"collectors": {"enabled": True, "sources": [source]}},
                  folder=tempfile.mkdtemp(prefix=name + "-", dir=WORK), name=name)


def coverage(e):
    return e.get("/api/v1/status")["file_source_coverage"]["rows"][0]


def brief(alerts):
    return "; ".join(sorted(f"{a['severity']} {a['type']}" for a in alerts)) or "no alert"


def serious(e):
    return [a for a in e.alerts("iot_shield") if a["severity"] in SERIOUS]


def devices(e):
    return {ip: d for d in e.get("/api/v1/devices?limit=20000")["devices"] for ip in d.get("ips") or []}


def expect_one(name, e, kind, level, words):
    def found():
        return [a for a in e.alerts("iot_shield", kind) if a["severity"] == level and words in a["description"]]
    wait(found, 90, 1)
    time.sleep(3)
    got = found()
    check(f"{ROW} {name}", len(got) == 1, f"{kind}, {level}, {len(got)} time(s): {got[0]['description'][:220] if got else brief(serious(e))}")


def learned(e):
    """Move the start of the learning time 20 days back while the engine is off."""
    path = os.path.join(e.config["bus"]["data_dir"], "iot", "devices.json")
    with open(path) as f:
        saved = json.load(f)
    early = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    saved["since"] = early
    for device in saved["devices"]:
        if "learn_since" in device:
            device["learn_since"] = early
    with open(path, "w") as f:
        json.dump(saved, f)


def lease():
    """An office laptop asks a real DHCP server for an address. The server was told
    to give the same one to another network card."""
    background("dnsmasq", "--keep-in-foreground", "--port=0", "--user=root", "--interface=lab0", "--bind-interfaces",
               "--dhcp-range=10.77.0.100,10.77.0.150,1h", f"--dhcp-host={LAPTOP_MAC},{OTHER_MAC},10.77.0.120", "--dhcp-authoritative", "--dhcp-leasefile=" + os.path.join(WORK, "leases"))
    time.sleep(2)
    return ask(LAPTOP_MAC)


def ask(mac):
    done = plant("udhcpc", "-i", "lab1", "-n", "-q", "-f", "-s", "/bin/true", "-x", "hostname:anna-laptop", check_exit=False, timeout=60)
    given = [line.split() for line in text(os.path.join(WORK, "leases")).splitlines()]
    address = next((x[2] for x in given if x[1] == mac), "")
    if not address:
        raise RuntimeError("no address was given: " + done.stdout + done.stderr + text(os.path.join(WORK, "dnsmasq.log")))
    return address


def live():
    engines = {"Suricata": engine("suricata", suricata()), "Zeek": engine("zeek", zeek())}
    try:
        for e in engines.values():
            e.start()
        ordinary()
        for name, e in engines.items():
            known = wait(lambda e=e: {PLC, CONTROL_ROOM} <= set(devices(e)) and coverage(e).get("lines"), 90, 1)
            time.sleep(5)
            check(f"{ROW} {name} learning", known and not serious(e), f"both ends are in the list: {bool(known)}; ordinary work gives {brief(serious(e))}")
        for e in engines.values():
            e.stop()
            learned(e)
            e.start()
        ordinary()
        for name, e in engines.items():
            read_again = wait(lambda e=e: coverage(e).get("lines"), 90, 1)
            time.sleep(5)
            listed = PLC in devices(e)
            check(f"{ROW} {name} after a restart", read_again and listed and not serious(e), f"the controller is still listed: {listed}; known work gives {brief(serious(e))}")

        send(STRANGER, 502, write(9500))
        send(OFFICE, 502, write(2200))
        send(CONTROL_ROOM, 20000, dnp3(0xC4, 10, 1, b"\xc2\x0d"))
        address = lease()
        for name, e in engines.items():
            expect_one(f"{name} stranger", e, "ot_new_contact", "HIGH", STRANGER)
            expect_one(f"{name} limit", e, "ot_out_of_range", "HIGH", "950 C")
            expect_one(f"{name} office", e, "ot_command_outside", "HIGH", OFFICE)
            expect_one(f"{name} restart order", e, "dnp3_control_command", "CRITICAL", CONTROL_ROOM)
            laptop = wait(lambda e=e: devices(e).get(address), 150, 2) or {}
            named = laptop.get("name") == "anna-laptop" or name == "Suricata"  # it logs the answer, which need not have the name
            check(f"{ROW} {name} DHCP", laptop.get("mac") == LAPTOP_MAC and named, f"{address} is listed as {laptop.get('name')} with {laptop.get('mac')}")
            expect_one(f"{name} new device", e, "new_device", "LOW", address)
            check(f"{ROW} {name} one owner", not e.alerts("iot_shield", "device_address_twice"), "one laptop with one address is not reported")
            damaged = coverage(e).get("unconfirmed_lines") or 0
            check(f"{ROW} {name} readable", damaged == 0, f"records that were not understood: {damaged}")
            shown = sh(BIN, "devices", "--config", e.path, env=e.env(), cwd=e.folder, check_exit=False)
            check(f"{ROW} {name} command", shown.returncode == 0 and PLC in shown.stdout, f"1sec devices exits {shown.returncode} and shows the controller")

        for mac in (OTHER_MAC, LAPTOP_MAC):
            plant("ip", "link", "set", "lab1", "address", mac)
            again = ask(mac)
            if again != address:
                raise RuntimeError(f"{mac} got {again}, not {address}")
            time.sleep(5)
        for name, e in engines.items():
            expect_one(f"{name} address twice", e, "device_address_twice", "MEDIUM", address)
    finally:
        for e in engines.values():
            e.stop()
        sh("docker", "rm", "-f", "plant-zeek", check_exit=False)
        for process in RUNNING:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)


def samples():
    made, logs = os.path.join(WORK, "converted"), os.path.join(WORK, "samples")
    os.makedirs(made)
    os.makedirs(logs)
    counts = icsnpp_samples.convert(ICSNPP, made)
    missing = [log for log, n in counts.items() if not n]
    check(f"{ROW} samples found", not missing, f"published lines: {counts}")
    for log in counts:  # the reader begins at the end of a file that is already there
        open(os.path.join(logs, log + ".log"), "w").close()
    e = Engine({"iot_shield": {}}, extra={"collectors": {"enabled": True, "sources": [{"type": "zeek", "log_path": logs}]}},
               folder=tempfile.mkdtemp(prefix="samples-", dir=WORK), name="samples")
    with e:
        time.sleep(5)
        for log in counts:
            with open(os.path.join(made, log + ".log")) as source, open(os.path.join(logs, log + ".log"), "a") as out:
                out.write(source.read())
        total = sum(counts.values())
        seen = wait(lambda: (coverage(e).get("lines") or 0) >= total, 120, 2)
        row = coverage(e)
        check(f"{ROW} samples readable", seen and not row.get("unconfirmed_lines"), f"{row.get('lines')} of {total} lines read, {row.get('unconfirmed_lines') or 0} not understood")
        for name, kind, level in (("S7 stop", "s7_control_command", "CRITICAL"), ("CIP write", "cip_control_command", "MEDIUM"),
                                  ("BACnet restart", "bacnet_control_command", "CRITICAL"), ("DNP3 switch", "dnp3_control_command", "HIGH"),
                                  ("OPC UA write", "opcua_suspicious_op", "MEDIUM"), ("OPC UA new nodes", "opcua_suspicious_op", "CRITICAL"), ("Modbus write", "modbus_write_command", "HIGH")):
            got = wait(lambda: [a for a in e.alerts("iot_shield", kind) if a["severity"] == level], 30, 1)
            check(f"{ROW} sample {name}", bool(got), f"{level} {kind}: {len(got)}")
        upload = [a for a in e.alerts("iot_shield") if "Upload" in a["description"]]
        check(f"{ROW} sample S7 backup", not upload, f"reading the program out gives {brief(upload)}")


def main():
    network()
    for address, port, handler in ((PLC, 502, Modbus), (PLC, 20000, Dnp3)):
        threading.Thread(target=Server((address, port), handler).serve_forever, daemon=True).start()
    send(CONTROL_ROOM, 502, read())
    samples()
    live()


run_row(ROW, main)
