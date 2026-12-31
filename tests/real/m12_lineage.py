"""M12: signed dataset history over a real public dataset (Palmer penguins, CC0).

Envelopes are made by securesystemslib, the DSSE library behind python-tuf, and
once by openssl alone. Keys come from openssl, file hashes from sha256sum.

Needs: securesystemslib, openssl, sha256sum, DATASET (penguins.csv), ONESEC_BIN.
"""
import base64
import datetime
import hashlib
import json
import os
import shutil
import tempfile
import time

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from securesystemslib.dsse import Envelope
from securesystemslib.signer import CryptoSigner

from lib import Engine, check, kinds, run_row, sh, wait

ROW = "M12"
WORK = tempfile.mkdtemp(prefix="m12-")
PAYLOAD_TYPE = "application/vnd.1sec.dataset-lineage+json"
DATASET = "penguins"
SOURCE = "palmer-station"


def path(name):
    return os.path.join(WORK, name)


def key(name, *algorithm):
    sh("openssl", "genpkey", *algorithm, "-out", path(name + ".key"))
    sh("openssl", "pkey", "-in", path(name + ".key"), "-pubout", "-out", path(name + ".pub"))
    with open(path(name + ".key"), "rb") as f:
        return CryptoSigner(load_pem_private_key(f.read(), None)), path(name + ".pub")


def digest(folder):
    """The dataset hash as documented: one file's hash, or the hash of the sorted sha256sum lines."""
    names = sorted(os.listdir(folder))
    lines = sh("sha256sum", "--", *names, cwd=folder).stdout
    files = [{"path": line.split("  ", 1)[1], "sha256": line.split()[0]} for line in lines.splitlines()]
    if len(files) == 1:
        return files, files[0]["sha256"]
    return files, sh("sha256sum", input=lines).stdout.split()[0]


def manifest(version, parent, folder, day):
    files, dataset = digest(folder)
    body = {"dataset_id": DATASET, "version": version, "created_at": f"2026-12-{day:02d}T00:00:00Z", "source": SOURCE, "files": files}
    if parent:
        body["parent_sha256"] = hashlib.sha256(parent).hexdigest()
    return json.dumps(body).encode(), dataset


def envelope(payload, signer):
    out = Envelope(payload=payload, payload_type=PAYLOAD_TYPE, signatures={})
    out.sign(signer)
    return out.to_dict()


def envelope_openssl(payload, keyfile):
    """DSSE v1 signed with openssl only."""
    encoded = f"DSSEv1 {len(PAYLOAD_TYPE)} {PAYLOAD_TYPE} {len(payload)} ".encode() + payload
    with open(path("pae"), "wb") as f:
        f.write(encoded)
    sh("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", keyfile, "-in", path("pae"), "-out", path("sig"))
    with open(path("sig"), "rb") as f:
        signature = base64.b64encode(f.read()).decode()
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(), "signatures": [{"sig": signature}]}


def publish(folder, name, document):
    with open(os.path.join(folder, name + ".part"), "w") as f:
        json.dump(document, f)
    os.replace(os.path.join(folder, name + ".part"), os.path.join(folder, name))


def versions():
    """Three real releases of the dataset: a first cut, more rows, then a second file."""
    with open(os.environ["DATASET"]) as f:
        lines = f.readlines()
    folders = {}
    for version, rows in ((1, lines[:120]), (2, lines[:240]), (3, lines)):
        folders[version] = path(f"data-v{version}")
        os.mkdir(folders[version])
        with open(os.path.join(folders[version], "penguins.csv"), "w") as f:
            f.writelines(rows)
    with open(os.path.join(folders[3], "species.csv"), "w") as f:
        f.write("".join(sorted({line.split(",")[0] + "\n" for line in lines[1:]})))
    folders["changed"] = path("data-changed")
    shutil.copytree(folders[2], folders["changed"])
    target = os.path.join(folders["changed"], "penguins.csv")
    with open(target) as f:
        text = f.read()
    with open(target, "w") as f:
        f.write(text.replace("Torgersen", "Torgerson", 1))
    return folders


def event(dataset_hash, rows=None, **extra):
    details = {"dataset_id": DATASET, "source": SOURCE, "hash": dataset_hash, "lineage_id": "release", "record_count": rows or 100,
               "observed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    return dict({"type": "dataset_update", "source": SOURCE, "summary": "dataset loaded", "details": details}, **extra)


def main():
    folders = versions()
    signers = {name: key(name, *algorithm) for name, algorithm in (
        ("ecdsa", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        ("ed25519", ["-algorithm", "ed25519"]),
        ("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]),
        ("stranger", ["-algorithm", "ed25519"]))}
    signer = signers["ecdsa"][0]
    keys = [signers[n][1] for n in ("ecdsa", "ed25519", "rsa")]

    v1, d1 = manifest(1, None, folders[1], 1)
    v2, d2 = manifest(2, v1, folders[2], 2)
    v3, d3 = manifest(3, v2, folders[3], 3)
    changed = digest(folders["changed"])[1]
    history = path("history")
    os.mkdir(history)
    publish(history, "v1.json", envelope(v1, signer))
    v2_document = envelope(v2, signers["ed25519"][0])
    settings = {"dataset_lineage": {"public_keys": keys, "manifest_dir": history, "state_file": path("lineage-state.json"),
                                    "require_signed": True, "check_seconds": 1}}
    home = tempfile.mkdtemp(dir=WORK)

    def lineage(engine):
        return [a for a in engine.alerts("data_poisoning") if a["type"].startswith("dataset_lineage")]

    def send(engine, label, dataset_hash, counter, alert):
        before = engine.evidence("data_poisoning")["dataset_lineage"]
        event_id = engine.send(event(dataset_hash))
        wait(lambda: engine.evidence("data_poisoning")["dataset_lineage"][counter] > before[counter]
             and (not alert or engine.alerts_for(event_id, "data_poisoning")), 20)
        time.sleep(0.5)
        after = engine.evidence("data_poisoning")["dataset_lineage"]
        moved = {k: after[k] - before[k] for k in ("Verified", "Mismatch", "Rollback", "Unverifiable") if after[k] != before[k]}
        got = kinds([a for a in engine.alerts_for(event_id, "data_poisoning") if a["type"].startswith("dataset_lineage")])
        check(ROW, moved == {counter: 1} and got == ([alert] if alert else []), f"{label}: counted {moved}, alerts {got}")

    def history_case(engine, label, change, undo, kind):
        """Change the manifest folder while the engine runs and expect one kind of alert."""
        before = len([a for a in lineage(engine) if a["type"] == kind])
        change()
        found = wait(lambda: [a for a in lineage(engine) if a["type"] == kind][before:], 20)
        check(ROW, found, f"{label}: {kinds(found) or kinds(lineage(engine))} {found[-1]['description'][:200] if found else ''}")
        undo()
        time.sleep(3)

    with Engine({"data_poisoning": settings}, folder=home) as engine:
        def stats():
            return engine.evidence("data_poisoning")["dataset_lineage"]

        check(ROW, stats()["TrustedDatasets"] == 1 and not lineage(engine), f"version 1 signed with ECDSA P-256 accepted: trusted {stats()['TrustedDatasets']}")
        send(engine, "version 1 loaded", d1, "Verified", None)
        publish(history, "v2.json", v2_document)
        time.sleep(3)
        send(engine, "version 2 signed with Ed25519, published while running", d2, "Verified", None)
        publish(history, "v3.json", envelope(v3, signers["rsa"][0]))
        time.sleep(3)
        send(engine, "version 3 (two files) signed with RSA 3072", d3, "Verified", None)
        check(ROW, not lineage(engine), f"the right history raises no lineage alert: {kinds(lineage(engine))}")
        send(engine, "one value changed in the file", changed, "Mismatch", "dataset_lineage_mismatch")
        send(engine, "old content of version 1 reported again", d1, "Rollback", "dataset_lineage_rollback")

        saved = path("v3.saved")
        history_case(engine, "newest manifest removed from the folder",
                     lambda: os.replace(os.path.join(history, "v3.json"), saved),
                     lambda: os.replace(saved, os.path.join(history, "v3.json")), "dataset_lineage_rollback")
        other, _ = manifest(3, v2, folders["changed"], 4)
        history_case(engine, "a second signed version 3 with the same parent",
                     lambda: publish(history, "v3b.json", envelope(other, signer)),
                     lambda: os.remove(os.path.join(history, "v3b.json")), "dataset_lineage_fork")
        orphan, _ = manifest(5, b"a version that was never published", folders["changed"], 5)
        history_case(engine, "a version whose parent is missing",
                     lambda: publish(history, "v5.json", envelope(orphan, signer)),
                     lambda: os.remove(os.path.join(history, "v5.json")), "dataset_lineage_broken")
        v4, _ = manifest(4, v3, folders["changed"], 6)
        history_case(engine, "version 4 signed by an unknown key",
                     lambda: publish(history, "v4.json", envelope(v4, signers["stranger"][0])),
                     lambda: os.remove(os.path.join(history, "v4.json")), "dataset_lineage_signature_invalid")
        forged = envelope(v3, signers["rsa"][0])
        forged["payload"] = base64.b64encode(v4).decode()
        history_case(engine, "payload replaced under a genuine signature",
                     lambda: publish(history, "v4.json", forged),
                     lambda: os.remove(os.path.join(history, "v4.json")), "dataset_lineage_signature_invalid")
        publish(history, "v4.json", envelope_openssl(v4, path("ed25519.key")))
        time.sleep(3)
        send(engine, "version 4 signed with openssl alone", changed, "Verified", None)
        check(ROW, stats()["TrustedDatasets"] == 1 and not stats()["LastError"], f"history is trusted again: {stats()}")

    os.replace(os.path.join(history, "v4.json"), path("v4.saved"))
    with Engine({"data_poisoning": settings}, folder=home, name="restarted") as engine:
        found = wait(lambda: [a for a in lineage(engine) if a["type"] == "dataset_lineage_rollback" and "version 4" in a["description"]], 20)
        check(ROW, found and engine.evidence("data_poisoning")["dataset_lineage"]["UntrustedDatasets"] == 1,
              f"newest version removed while the engine was stopped: {found[-1]['description'][:200] if found else kinds(lineage(engine))}")

    routine(folders, signer, keys)


def routine(folders, signer, keys):
    """require_signed with a state file: a signed next version is routine, not a hash alarm."""
    history = path("routine")
    os.mkdir(history)
    v1, d1 = manifest(1, None, folders[1], 1)
    v2, d2 = manifest(2, v1, folders[2], 2)
    publish(history, "v1.json", envelope(v1, signer))
    settings = {"dataset_lineage": {"public_keys": keys, "manifest_dir": history, "state_file": path("routine-state.json"),
                                    "require_signed": True, "check_seconds": 1}}
    with Engine({"data_poisoning": settings}, folder=tempfile.mkdtemp(dir=WORK)) as engine:
        engine.send(event(d1, 119, observation_only=True))
        time.sleep(2)
        publish(history, "v2.json", envelope(v2, signer))
        time.sleep(3)
        second = engine.send(event(d2, 239, observation_only=True))
        wait(lambda: engine.alerts_for(second, "data_poisoning"), 15)
        got = [(a["type"], a["severity"]) for a in engine.alerts_for(second, "data_poisoning")]
        check(ROW, got == [("dataset_signed_revision", "INFO")], f"signed version 1 then signed version 2 reported: {got}")


run_row(ROW, main)
