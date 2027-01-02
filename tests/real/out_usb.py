"""USB: the removable storage watch against storage the operating system sees.

Linux (root): the kernel's own virtual USB device (usbip-vudc) exports a mass
storage gadget, and the kernel's USB host (vhci-hcd) plugs it in. The engine
sees an ordinary USB disk in /sys. "out_usb.py block" tries "1sec usb block".
macOS: a real disk image. Only the documented limit applies: the volume name.
Windows: a virtual disk that is not USB, which must not be reported.
"""
import glob
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time

from lib import BIN, Engine, check, run_row, sh, wait

SYSTEM = platform.system()
ROW = "USB-" + {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}[SYSTEM]
TITLE = "Removable Storage Connected"
WORK = tempfile.mkdtemp(prefix="usb-")


def engine_for(folder, allowed=None):
    settings = {"usb_watch": True, "process_monitor": False, "realtime_enabled": False}
    if allowed:
        settings["usb_allowed"] = allowed
    return Engine({"runtime_watcher": settings}, folder=folder,
                  extra={"archive": {"enabled": True, "dir": os.path.join(folder, "archive"), "compress": False}})


def alerts(engine):
    return [a for a in engine.alerts() if a["title"] == TITLE]


def status(engine):
    return engine.evidence("runtime_watcher").get("usb_watch") or {}


def watching(engine):
    if not wait(lambda: status(engine).get("state") == "watching", 30):
        raise RuntimeError(f"the watch does not say it is watching: {status(engine)}")
    time.sleep(1)


def settle(seconds=12):
    time.sleep(seconds)  # the watch looks every 5 seconds


# Linux

def read(path):
    with open(path) as f:
        return f.read().strip()


class Stick:
    """One gadget on its own virtual controller, plugged in through usbip."""

    def __init__(self, number, serial):
        self.number, self.serial = number, serial
        self.udc = f"usbip-vudc.{number}"
        self.hash = hashlib.sha256(serial.encode()).hexdigest()[:16]
        self.allow_as = f"1209:0001:{self.hash}"
        image = os.path.join(WORK, f"stick{number}.img")
        sh("truncate", "-s", "64M", image)
        sh("mkfs.vfat", image)
        gadget = f"/sys/kernel/config/usb_gadget/test{number}"
        self.gadget = gadget
        write = lambda name, text: open(os.path.join(gadget, name), "w").write(text)
        os.makedirs(gadget + "/strings/0x409")
        os.makedirs(gadget + "/configs/c.1")
        os.makedirs(gadget + "/functions/mass_storage.0", exist_ok=True)
        write("idVendor", "0x1209")  # pid.codes, the pair reserved for tests
        write("idProduct", "0x0001")
        write("strings/0x409/serialnumber", serial)
        write("strings/0x409/manufacturer", "OneSec Test")
        write("strings/0x409/product", f"Virtual Stick {number}")
        write("functions/mass_storage.0/lun.0/removable", "1")
        write("functions/mass_storage.0/lun.0/file", image)
        os.symlink(gadget + "/functions/mass_storage.0", gadget + "/configs/c.1/mass_storage.0")
        write("UDC", self.udc)

    def disks(self):
        found = []
        for block in glob.glob("/sys/block/sd*"):
            path = os.path.realpath(block)
            at = path
            try:
                while at != "/" and not os.path.exists(at + "/serial"):
                    at = os.path.dirname(at)
                if at != "/" and read(at + "/serial") == self.serial and read(path + "/size") != "0":
                    found.append((os.path.basename(path), path))
            except OSError:
                continue  # it is being removed
        return found

    def plug(self):
        # Just after a detach the virtual device is still busy and refuses.
        if not wait(lambda: sh(USBIP, "attach", "-r", "127.0.0.1", "-d", self.udc, check_exit=False).returncode == 0, 20, 2):
            raise RuntimeError(f"{self.udc} cannot be attached")
        # The virtual controller of Linux sometimes drops the stick at once.
        for _ in range(3):
            if wait(self.disks, 20) or f"/{self.udc}" in sh(USBIP, "port", check_exit=False).stdout:
                break
            sh(USBIP, "attach", "-r", "127.0.0.1", "-d", self.udc, check_exit=False)
        if not wait(self.disks, 40):
            raise RuntimeError(f"no disk appeared for {self.udc}: {sh(USBIP, 'port', check_exit=False).stdout}"
                               f" {sh('dmesg', check_exit=False).stdout[-2000:]}")
        name, path = self.disks()[0]
        print(f"plugged in: /dev/{name} at {path}", flush=True)
        return name

    def unplug(self):
        ports = sh(USBIP, "port").stdout
        port = None
        for line in ports.splitlines():
            if line.startswith("Port "):
                port = line.split()[1].rstrip(":")
            if "usbip://" in line and line.rstrip().endswith("/" + self.udc):
                break
        else:
            raise RuntimeError(f"{self.udc} is not attached: {ports}")
        sh(USBIP, "detach", "-p", port)
        if not wait(lambda: not self.disks(), 30):
            raise RuntimeError("the disk did not disappear")


def sticks():
    """Two sticks of one model. Nothing is plugged in yet."""
    global USBIP
    release = os.uname().release
    USBIP = (glob.glob(f"/usr/lib/linux-tools/{release}/usbip") + glob.glob("/usr/lib/linux-tools/*/usbip"))[0]
    for module in (["libcomposite"], ["usbip-core"], ["usbip-vudc", "num=2"], ["vhci-hcd"], ["usb-storage"]):
        sh("modprobe", *module)
    if not os.path.isdir("/sys/kernel/config/usb_gadget"):
        sh("mount", "-t", "configfs", "none", "/sys/kernel/config", check_exit=False)
    one = Stick(0, "SERIALONE" + secrets.token_hex(8).upper())
    two = Stick(1, "SERIALTWO" + secrets.token_hex(8).upper())
    sh(os.path.join(os.path.dirname(USBIP), "usbipd"), "--device", "-D")
    time.sleep(2)
    print(f"kernel {release}: usbip-vudc gadgets plugged in through vhci-hcd", flush=True)
    return one, two


def block():
    """1sec usb block: new storage gives no disk, known storage does, and the way back."""
    one, two = sticks()
    rule = "/etc/udev/rules.d/10-1sec-usb-storage.rules"
    settings = os.path.join(WORK, "settings.yaml")

    def usb(*args, dry_run=False):
        with open(settings, "w") as f:
            f.write(f"enforcement:\n  enabled: true\n  dry_run: {str(dry_run).lower()}\n")
        done = sh(BIN, "usb", *args, *(["--config", settings] if args[0] == "block" else []), check_exit=False, env=dict(os.environ, NO_COLOR="1"))
        print(f"usb {' '.join(args)}: exit {done.returncode}\n{done.stdout}{done.stderr}", flush=True)
        return done

    def part(stick):
        """The storage part of a connected stick, as the kernel shows it."""
        for path in glob.glob("/sys/bus/usb/devices/*/serial"):
            if read(path) == stick.serial:
                return [p for p in glob.glob(os.path.dirname(path) + "/*:*/authorized")]
        return []

    one.plug()
    usb("block", "--yes", dry_run=True)
    usb("block")
    check(f"{ROW}-block-asks", not os.path.exists(rule), "with dry_run on, and without --yes, nothing was written")
    done = usb("block", "--yes")
    check(f"{ROW}-block", done.returncode == 0 and os.path.exists(rule) and one.serial in done.stdout, "the rule is there and the plan names the connected stick")
    sh("udevadm", "trigger", "--action=add", "--subsystem-match=usb")  # as at the start of the system
    sh("udevadm", "settle")
    time.sleep(3)
    check(f"{ROW}-block-keeps-connected", one.disks(), f"the stick that was connected: {one.disks()}")
    one.unplug()
    one.plug()
    check(f"{ROW}-block-keeps-known", one.disks(), f"the same stick, plugged in again: {one.disks()}")
    sh(USBIP, "attach", "-r", "127.0.0.1", "-d", two.udc)
    seen = wait(lambda: part(two), 20)
    time.sleep(12)
    check(f"{ROW}-block-new", seen and not two.disks() and [read(p) for p in part(two)] == ["0"],
          f"another stick of the same model: Linux sees {seen}, allowed {[read(p) for p in part(two)]}, disks {two.disks()}")
    done = usb("status")
    lines = done.stdout.splitlines()
    check(f"{ROW}-block-status", "New USB storage is blocked" in done.stdout and any("blocked " in x and two.serial in x for x in lines) and any("works " in x and one.serial in x for x in lines), lines)
    done = usb("allow")
    back = wait(two.disks, 40)
    check(f"{ROW}-allow", done.returncode == 0 and back and not os.path.exists(rule), f"the blocked stick without plugging it in again: {back}")
    two.unplug()
    two.plug()
    check(f"{ROW}-allow-new", two.disks(), f"plugged in again: {two.disks()}")
    one.unplug()
    two.unplug()


def linux():
    one, two = sticks()
    folder = os.path.join(WORK, "engine")
    os.makedirs(folder)

    one.plug()  # connected before the engine starts
    engine = engine_for(folder)
    with engine:
        watching(engine)
        settle()
        check(f"{ROW}-present-at-start", not alerts(engine) and status(engine)["devices_present"] >= 1,
              f"a stick that was plugged in at start: {len(alerts(engine))} alerts, the watch sees {status(engine)}")
        one.unplug()
        settle()
        name = one.plug()
        wait(lambda: alerts(engine), 20)
        settle()
        found = alerts(engine)
        first = found[0] if found else {"metadata": {}}
        meta = first["metadata"]
        check(f"{ROW}-connect", len(found) == 1 and first.get("severity") == "LOW" and meta.get("bus") == "usb"
              and meta.get("vendor_id") == "1209" and meta.get("product_id") == "0001" and meta.get("vendor") == "OneSec Test"
              and meta.get("product") == "Virtual Stick 0" and meta.get("serial_hash") == one.hash
              and meta.get("allow_as") == one.allow_as and meta.get("device") == name,
              f"{len(found)} alert after 12s of being connected: {first.get('severity')} {meta}")
        allow_as = meta.get("allow_as", "")
        one.unplug()
        settle()
        one.plug()
        wait(lambda: len(alerts(engine)) >= 2, 20)
        settle()
        check(f"{ROW}-reconnect", len(alerts(engine)) == 2, f"unplugged and plugged in again: {len(alerts(engine))} alerts in all")
        one.unplug()
        time.sleep(6)

    engine = engine_for(folder, allowed=[allow_as])
    with engine:
        watching(engine)
        before = len(alerts(engine))
        one.plug()
        wait(lambda: status(engine).get("allowed"), 20)
        settle()
        check(f"{ROW}-allow-list", status(engine).get("allowed") == 1 and len(alerts(engine)) == before,
              f"usb_allowed holds the allow_as value: {len(alerts(engine)) - before} new alerts, watch {status(engine)}")
        two.plug()
        wait(lambda: len(alerts(engine)) > before, 20)
        settle()
        new = [a for a in alerts(engine) if a["metadata"].get("serial_hash") == two.hash]
        check(f"{ROW}-not-allowed", len(new) == 1 and new[0]["severity"] == "MEDIUM" and len(alerts(engine)) == before + 1,
              f"another stick of the same model: {[(a['severity'], a['metadata'].get('allow_as')) for a in new]}")
        serials = (one.serial, two.serial)
        answers = {path: json.dumps(engine.api("GET", path)[1]) for path in
                   ("/api/v1/alerts?limit=1000", "/api/v1/modules", "/api/v1/status", "/api/v1/logs?limit=1000",
                    "/api/v1/enforce/history?limit=1000")}
        one.unplug()
        two.unplug()

    in_api = [p for p, text in answers.items() if any(s.lower() in text.lower() for s in serials)]
    in_files, hashed, files = [], 0, 0
    for directory, _, names in os.walk(folder):
        for name in names:
            with open(os.path.join(directory, name), "rb") as f:
                data = f.read().lower()
            files += 1
            hashed += one.hash.encode() in data
            in_files += [name for s in serials if s.lower().encode() in data]
    check(f"{ROW}-serial-nowhere", not in_api and not in_files and one.hash in answers["/api/v1/alerts?limit=1000"] and hashed,
          f"serial number in API answers: {in_api}; in {files} files of logs and data: {in_files}; "
          f"its hash is in the API and in {hashed} files")


# macOS

def image(name):
    path = os.path.join(WORK, name + ".dmg")
    sh("hdiutil", "create", "-size", "20m", "-fs", "HFS+", "-volname", name, path)
    return path


def attach(path, name):
    sh("hdiutil", "attach", path)
    if not wait(lambda: os.path.ismount("/Volumes/" + name), 30):
        raise RuntimeError(f"{name} was not mounted")


def detach(name):
    # Spotlight may still be looking at a new disk.
    if not wait(lambda: sh("hdiutil", "detach", "/Volumes/" + name, "-force", check_exit=False).returncode == 0 or not os.path.ismount("/Volumes/" + name), 60, 2):
        raise RuntimeError(f"{name} could not be taken out")


def macos():
    present, plugged, downloaded = image("THERE"), image("STICK"), image("FETCHED")
    sh("xattr", "-w", "com.apple.quarantine", f"0081;{int(time.time()):x};Safari;", downloaded)
    attach(present, "THERE")
    folder = os.path.join(WORK, "engine")
    os.makedirs(folder)
    engine = engine_for(folder)
    with engine:
        watching(engine)
        settle()
        check(f"{ROW}-present-at-start", not alerts(engine), f"an image mounted at start: {len(alerts(engine))} alerts, {status(engine)}")
        attach(plugged, "STICK")
        wait(lambda: alerts(engine), 20)
        settle()
        found = alerts(engine)
        meta = found[0]["metadata"] if found else {}
        check(f"{ROW}-disk-image", len(found) == 1 and meta.get("allow_as") == "volume:STICK" and meta.get("bus") == "volume"
              and "serial_hash" not in meta and "vendor_id" not in meta,
              f"the documented limit, a disk image is reported by its volume name only: {meta}")
        detach("STICK")
        settle()
        attach(plugged, "STICK")
        wait(lambda: len(alerts(engine)) >= 2, 20)
        check(f"{ROW}-reconnect", len(alerts(engine)) == 2, f"detached and attached again: {len(alerts(engine))} alerts")
        detach("STICK")
        attach(downloaded, "FETCHED")
        settle()
        flags = [l for l in sh("mount").stdout.splitlines() if "FETCHED" in l]
        check(f"{ROW}-downloaded-image", len(alerts(engine)) == 2,
              f"an image marked as downloaded ({flags}): {len(alerts(engine)) - 2} alerts")
        detach("FETCHED")
        time.sleep(6)
    engine = engine_for(folder, allowed=["volume:STICK"])
    with engine:
        watching(engine)
        before = len(alerts(engine))
        attach(plugged, "STICK")
        wait(lambda: status(engine).get("allowed"), 20)
        settle()
        check(f"{ROW}-allow-list", status(engine).get("allowed") == 1 and len(alerts(engine)) == before,
              f"usb_allowed volume:STICK: {len(alerts(engine)) - before} new alerts, {status(engine)}")
        detach("STICK")
    detach("THERE")


# Windows

def windows():
    folder = os.path.join(WORK, "engine")
    os.makedirs(folder)
    vhd = os.path.join(WORK, "disk.vhdx")
    engine = engine_for(folder)
    with engine:
        watching(engine)
        script = os.path.join(WORK, "create.txt")
        with open(script, "w") as f:
            f.write(f'create vdisk file="{vhd}" maximum=64 type=expandable\nattach vdisk\ncreate partition primary\n'
                    'format fs=ntfs quick label=TESTDISK\nassign letter=V\n')
        sh("diskpart", "/s", script)
        if not wait(lambda: os.path.exists("V:\\"), 40):
            raise RuntimeError("the virtual disk got no drive letter")
        settle()
        bus = sh("powershell", "-NoProfile", "-Command",
                 "(Get-Partition -DriveLetter V | Get-Disk).BusType").stdout.strip()
        check(f"{ROW}-virtual-disk-not-usb", not alerts(engine) and status(engine)["state"] == "watching" and bus != "USB",
              f"a real virtual disk attached while running (Windows calls its bus {bus!r}) is not removable or USB storage: "
              f"{len(alerts(engine))} alerts, {status(engine)}. No USB disk can be made on this runner")


run_row(ROW, block if sys.argv[1:] == ["block"] else {"Linux": linux, "Darwin": macos, "Windows": windows}[SYSTEM])
