"""The maker of a network card, from the real files of the IEEE and Wireshark.

Devices with hardware addresses from all over the lists are shown to the engine.
The right maker comes from a reader of its own here, and for the file of
Wireshark also from tshark, which has the same list built in.

Needs: curl, tshark, ONESEC_BIN. Downloads four public lists once.
"""
import collections
import csv
import json
import os
import random
import subprocess
import tempfile
import time
import unicodedata

from lib import BIN, Engine, check, run_row, sh, wait

ROW = "MAKERS"
WORK = tempfile.mkdtemp(prefix="makers-")
IEEE = {"oui.csv": "https://standards-oui.ieee.org/oui/oui.csv", "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv", "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv"}
WIRESHARK = "https://www.wireshark.org/download/automated/data/manuf"
dice = random.Random(11)


def fetch(name, address):
    file = os.path.join(WORK, name)
    done = subprocess.run(["curl", "-fsSL", "--retry", "4", "--retry-all-errors", "-m", "180", "-A", "integration-test", "-o", file, address], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"{address} could not be fetched: {done.stderr}")
    return file


def plain(text):
    """Without signs that nobody can see. The IEEE has some in its names."""
    return " ".join("".join(c for c in text if unicodedata.category(c) != "Cf").split())


def ieee_blocks(files):
    """First digits to all names that the lists give them. A few stand there twice."""
    blocks = collections.defaultdict(set)
    for file in files:
        with open(file, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                blocks[row["Assignment"].lower()].add(plain(row["Organization Name"]))
    return blocks


def manuf_blocks(text):
    blocks = collections.defaultdict(set)
    for line in text.splitlines():
        parts = [p.strip() for p in line.partition("#")[0].split("\t")]
        if len(parts) >= 2:
            digits, _, bits = parts[0].partition("/")
            digits = digits.replace(":", "").lower()
            blocks[digits[:int(bits) // 4] if bits else digits].add(plain(parts[-1]))
    return blocks


def maker(blocks, mac):
    """The names of the longest block that an address is in."""
    digits = mac.replace(":", "")
    if digits[1] in "2367abef":
        return {""}
    for size in (9, 7, 6):
        names = {n for n in blocks.get(digits[:size], ()) if n.lower() not in ("private", "ieee registration authority")}
        if names:
            return names
    return {""}


def sample(blocks):
    """Addresses in blocks of all three sizes, and some that belong to nobody."""
    macs = []
    for size, many in ((6, 500), (7, 300), (9, 300)):
        known = sorted(b for b in blocks if len(b) == size)
        macs += [b + "".join(dice.choice("0123456789abcdef") for _ in range(12 - size)) for b in dice.sample(known, min(many, len(known)))]
    shared = sorted(b for b in blocks if len(b) == 6 and "IEEE Registration Authority" in blocks[b])
    macs += [b + "%06x" % dice.randrange(1 << 24) for b in dice.sample(shared, 60)]
    macs += ["%012x" % dice.randrange(1 << 48) for _ in range(60)]
    macs = [m for m in dict.fromkeys(macs) if not int(m[1], 16) & 1]  # no address of a group
    return [":".join(m[i:i + 2] for i in range(0, 12, 2)) for m in macs]


def shown(files, macs, name):
    """What `1sec devices` says about the makers."""
    with Engine({"iot_shield": {"device_list": True, "maker_files": files}}, name=name) as e:
        for i, mac in enumerate(macs):
            e.send({"source": "lab", "type": "device_connect", "summary": "a device", "source_ip": f"10.{20 + i // 60000}.{i // 250}.{i % 250 + 1}",
                    "details": {"device_id": f"device-{i}", "mac_address": mac}})

        def devices():
            done = sh(BIN, "devices", "--json", "--config", e.path, "--api-key", e.key, env=e.env(), cwd=e.folder)
            return json.loads(done.stdout)["devices"]
        wait(lambda: len(devices()) >= len(macs), 60, 2)
        time.sleep(1)
        rows = devices()
        table = sh(BIN, "devices", "--config", e.path, "--api-key", e.key, env=e.env(), cwd=e.folder).stdout
        export = sh(BIN, "devices", "export", "--config", e.path, "--api-key", e.key, env=e.env(), cwd=e.folder).stdout
        return {(row.get("mac") or row.get("mac_address") or "").lower(): row.get("card_maker", "") for row in rows}, table, export


def compare(name, files, blocks, macs):
    got, table, export = shown(files, macs, name.replace(" ", "-"))
    wrong = [(mac, got.get(mac), sorted(maker(blocks, mac))) for mac in macs if plain(got.get(mac) or "") not in maker(blocks, mac)]
    named = sum(1 for mac in macs if got.get(mac))
    check(f"{ROW} {name}", len(got) >= len(macs) and not wrong and named > 800, f"{len(macs)} devices, {named} with a maker, {len(wrong)} wrong: {wrong[:5]}")
    check(f"{ROW} {name}, table and export", " (card)" in table and "(card)" not in export and "card_maker" not in export, f"{table.count('(card)')} lines of the table name the card, the export does not")
    return got


def main():
    files = [fetch(name, address) for name, address in IEEE.items()]
    blocks = ieee_blocks(files)
    sizes = collections.Counter(len(b) for b in blocks)
    check(f"{ROW} IEEE files", sizes[6] > 30000 and sizes[7] > 3000 and sizes[9] > 3000, f"blocks by number of digits: {dict(sizes)}")
    macs = sample(blocks)
    by_ieee = compare("IEEE", files, blocks, macs)

    manuf = fetch("manuf", WIRESHARK)
    with open(manuf, encoding="utf-8") as f:
        sharks = manuf_blocks(f.read())
    by_shark = compare("Wireshark", [manuf], sharks, macs)
    both = [m for m in macs if by_ieee.get(m) and by_shark.get(m)]
    print(f"NUMBER {ROW}: {sum(by_ieee[m].lower() == by_shark[m].lower() for m in both)} of {len(both)} makers have the same name in both lists", flush=True)
    built_in = os.path.join(WORK, "tshark-manuf")
    with open(built_in, "w", encoding="utf-8") as f:
        f.write(sh("tshark", "-G", "manuf").stdout)
    with open(built_in, encoding="utf-8") as f:
        compare("list of tshark", [built_in], manuf_blocks(f.read()), macs)

    for name, text in (("web page", "<!DOCTYPE html><html><body>Not found</body></html>\n"), ("empty file", "")):
        with open(os.path.join(WORK, "bad"), "w") as f:
            f.write(text)
        done = Engine({"iot_shield": {"device_list": True, "maker_files": [os.path.join(WORK, "bad")]}}, name="bad").validate()
        check(f"{ROW} {name} in place of a list", done.returncode != 0 and "no maker was found" in done.stdout + done.stderr, (done.stdout + done.stderr).strip()[-300:])


run_row(ROW, main)
