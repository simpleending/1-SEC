"""M03: CISA's published CSAF 2.0 advisories against a device list of real products.

Versions and expected states were read from these advisories (cisagov/CSAF at
the pinned commit). The whole 2026 OT folder is loaded, as an operator would.

Needs: CSAF_REPO (a full clone), ONESEC_BIN.
"""
import datetime
import glob
import json
import os
import shutil
import tempfile

from lib import Engine, check, run_row, sh, wait

ROW = "M03"
WORK = tempfile.mkdtemp(prefix="m03-")
REPO = os.environ["CSAF_REPO"]
YEAR = "csaf_files/OT/white/2026"
REVISED = YEAR + "/icsa-26-085-02.json"
FIRST_REVISION = "ecf0048090141a8997376012c796e0ff7b9da717"

# id, vendor, product, firmware, expected state, advisory that must be linked
DEVICES = [
    ("advant-old", "ABB", "800xA for Advant Master", "6.1.1-3", "affected", "ICSA-26-195-01"),
    ("advant-clean", "ABB", "800xA for Advant Master", "6.1.1-4", "not_affected", "ICSA-26-195-01"),
    ("advant-fixed", "ABB", "800xA for Advant Master", "6.2.0-3", "fixed", "ICSA-26-195-01"),
    ("tmac-old", "ABB", "T-MAC Plus", "4.0-24", "affected", "ICSA-26-195-03"),
    ("tmac-fixed", "ABB", "T-MAC Plus", "4.0-25", "fixed", "ICSA-26-195-03"),
    ("tmac-other", "ABB", "T-MAC Plus", "4.0-99", "unknown", None),
    # Ranges: every version (vers:all/*), and versions before 3.60 (vers:intdot/<3.60).
    ("m340", "Schneider Electric", "Modicon M340 X80 Ethernet Communication modules", "3.60", "affected", "ICSA-26-260-04"),
    ("noe-old", "Schneider Electric", "Modbus/TCP Ethernet Modicon M340 module", "3.50", "affected", "ICSA-26-260-04"),
    ("noe-fixed", "Schneider Electric", "Modbus/TCP Ethernet Modicon M340 module", "3.60", "fixed", "ICSA-26-260-04"),
    ("eibport-old", "ABB", "EIBPORT V3 KNX", "3.9.1", "affected", "ICSA-26-148-03"),
    ("eibport-new", "ABB", "EIBPORT V3 KNX", "3.9.3", "version_not_listed", None),
    ("cmg", "OpenCode Systems", "Custom Messaging Gateway", "6.32.2", "affected", "ICSA-26-085-02"),
    ("ussd", "OpenCode Systems", "USSD Gateway", "6.32.2", "unknown", None),
]


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def inventory(path, rows):
    devices = [{"id": row[0], "ip": f"10.20.0.{n}", "mac": f"02:00:00:00:00:{n:02x}", "vendor": row[1], "model": row[2],
                "firmware_version": row[3], "firmware_date": "2025-06-30", "observed_at": now(), "source": "asset register"}
               for n, row in enumerate(rows, 10)]
    with open(path, "w") as f:
        json.dump({"devices": devices}, f)
    return path


def status(engine):
    return engine.evidence("iot_shield")["device_inventory"]


def states(engine):
    return {row["ID"]: (row["AdvisoryState"], sorted({x["Advisory"] for x in row["AdvisoryLinks"] or []})) for row in status(engine)["Rows"]}


def engine_for(devices, advisories, name):
    settings = {"device_inventory": devices, "csaf_advisories": advisories}
    return Engine({"iot_shield": settings}, folder=tempfile.mkdtemp(dir=WORK), name=name)


def whole_folder():
    folder = os.path.join(REPO, YEAR)
    files = glob.glob(os.path.join(folder, "*.json"))
    devices = inventory(os.path.join(WORK, "devices.json"), DEVICES)
    with engine_for(devices, folder, "all") as engine:
        seen = status(engine)
        check(ROW, seen["Advisories"] + seen["AdvisoriesDraftSkipped"] == len(files) and seen["AdvisoriesUnusable"] == 0,
              f"{len(files)} published advisories in the folder: {seen['Advisories']} loaded, {seen['AdvisoriesDraftSkipped']} drafts, "
              f"{seen['AdvisoriesUnusable']} unusable {seen['AdvisoryProblem']}")
        got = states(engine)
        for device, vendor, product, firmware, want, advisory in DEVICES:
            state, linked = got[device]
            check(ROW, state == want and (advisory is None or advisory in linked),
                  f"{vendor} {product} {firmware}: {state}, expected {want}; linked {linked}")
        found = wait(lambda: engine.alerts("iot_shield", "device_advisory_match"), 20)
        affected = sum(1 for d in DEVICES if d[4] == "affected")
        check(ROW, found and f"{affected} of {len(DEVICES)} inventory devices" in found[0]["description"],
              f"start-up alert: {found[0]['description'][:200] if found else 'none'}")

        # Device reports that do not fit the list.
        engine.send({"type": "firmware_check", "source": "site-survey", "source_ip": "10.20.0.10", "summary": "survey",
                     "details": {"mac_address": "02:00:00:00:00:0a", "firmware_version": "6.1.1-4", "device_id": "advant-old"}})
        engine.send({"type": "firmware_check", "source": "site-survey", "source_ip": "10.20.0.200", "summary": "survey",
                     "details": {"mac_address": "02:00:00:00:00:c8", "firmware_version": "1.0"}})
        wait(lambda: status(engine)["EventsUnlisted"] and status(engine)["EventsDifferent"], 20)
        seen = status(engine)
        check(ROW, seen["EventsDifferent"] == 1 and seen["EventsUnlisted"] == 1 and engine.alerts("iot_shield", "device_not_in_inventory")
              and engine.alerts("iot_shield", "device_inventory_firmware_difference"),
              f"a changed firmware report and an unlisted address: different {seen['EventsDifferent']}, unlisted {seen['EventsUnlisted']}")


def revisions():
    rows = [("cmg",) + DEVICES[-2][1:4], ("ussd",) + DEVICES[-1][1:4]]
    devices = inventory(os.path.join(WORK, "gateways.json"), rows)
    first = sh("git", "-C", REPO, "show", f"{FIRST_REVISION}:{REVISED}").stdout
    with open(os.path.join(REPO, REVISED)) as f:
        latest = f.read()
    v1, v2 = (json.loads(x)["document"]["tracking"] for x in (first, latest))
    print(f"{v1['id']} revisions used: {v1['version']} and {v2['version']}", flush=True)
    folder = os.path.join(WORK, "advisories")
    os.mkdir(folder)

    def put(name, text):
        with open(os.path.join(folder, name), "w") as f:
            f.write(text)

    def run(label, want, unusable):
        with engine_for(devices, folder, "revision") as engine:
            got = {k: v[0] for k, v in states(engine).items()}
            seen = status(engine)
            check(ROW, got == want and seen["AdvisoriesUnusable"] == unusable,
                  f"{label}: {got}, unusable {seen['AdvisoriesUnusable']} {seen['AdvisoryProblem'].replace(folder, '')}")
            return got

    put("advisory.json", first)
    run("first published revision", {"cmg": "unknown", "ussd": "affected"}, 0)
    put("advisory.json", latest)
    run("replaced by the revised advisory, which withdraws the USSD Gateway statement", {"cmg": "affected", "ussd": "unknown"}, 0)
    put("advisory-old.json", first)
    with engine_for(devices, folder, "both") as engine:
        got = {k: v[0] for k, v in states(engine).items()}
        seen = status(engine)
        check(ROW, seen["AdvisoriesUnusable"] == 1 and engine.alerts("iot_shield", "csaf_advisories_unusable"),
              f"both revisions left in the folder are reported: unusable {seen['AdvisoriesUnusable']}")
        check(ROW, got == {"cmg": "affected", "ussd": "affected"},
              f"both revisions count, so what either one lists stays affected: {got}")


def main():
    whole_folder()
    revisions()


run_row(ROW, main)
