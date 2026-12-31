"""M08: Content Credentials made by the official c2patool with its published test certificate.

Needs: c2patool, C2PA_SAMPLE (the tool's sample folder), ImageMagick, openssl, ONESEC_BIN.
"""
import base64
import json
import os
import tempfile
import time

from lib import Engine, check, kinds, run_row, sh, wait

ROW = "M08"
WORK = tempfile.mkdtemp(prefix="m08-")
SAMPLE = os.environ["C2PA_SAMPLE"]


def path(name):
    return os.path.join(WORK, name)


def read(name):
    with open(name, "rb") as f:
        return f.read()


def write(name, data):
    with open(path(name), "wb") as f:
        f.write(data)
    return path(name)


def tool_says(image, anchors):
    """c2patool's own reading of a file, as the reference."""
    done = sh("c2patool", image, "trust", "--trust_anchors", anchors, check_exit=False)
    if done.returncode != 0:
        return "no credential" if "No claim found" in done.stderr else done.stderr.strip()[-200:]
    report = json.loads(done.stdout)
    codes = [s.get("code", "") for s in report.get("validation_status", [])]
    return f"{report.get('validation_state', '?')} {codes}"


def main():
    manifest = {"private_key": os.path.join(SAMPLE, "es256_private.key"), "sign_cert": os.path.join(SAMPLE, "es256_certs.pem"),
                "alg": "es256", "claim_generator_info": [{"name": "integration-test", "version": "1"}],
                "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.edited"}]}}]}
    write("manifest.json", json.dumps(manifest).encode())
    anchors = os.path.join(SAMPLE, "trust_anchors.pem")
    images = {}
    for kind in ("jpg", "png"):
        sh("convert", os.path.join(SAMPLE, "image.jpg"), "-resize", "800x800>", path("plain." + kind))
        sh("c2patool", path("plain." + kind), "-m", path("manifest.json"), "-o", path("signed." + kind))
        signed = read(path("signed." + kind))
        changed = bytearray(signed)
        # One byte of picture data, away from the credential near the start of the file.
        changed[len(changed) - 40] ^= 0x01
        images[kind] = (read(path("plain." + kind)), signed, bytes(changed))
        write("changed." + kind, bytes(changed))
        for name in ("signed", "changed", "plain"):
            print(f"c2patool {name}.{kind}: {tool_says(path(f'{name}.{kind}'), anchors)}", flush=True)

    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
       "-subj", "/CN=Unrelated root", "-keyout", path("other.key"), "-out", path("other.pem"))

    def run(name, trust, cases):
        with Engine({"deepfake_shield": {"content_credentials": {"trust_anchors": trust}}}, folder=tempfile.mkdtemp(dir=WORK), name=name) as engine:
            for label, data, counter, alert in cases:
                before = engine.evidence("deepfake_shield")["content_credentials"]
                event_id = engine.send({"type": "video_upload", "source": "intake", "summary": label,
                                        "details": {"frames": [base64.b64encode(data).decode()]}})
                wait(lambda: engine.evidence("deepfake_shield")["content_credentials"] != before, 20)
                time.sleep(0.5)
                after = engine.evidence("deepfake_shield")["content_credentials"]
                moved = {k: after[k] - before[k] for k in after if k != "Enabled" and after[k] != before[k]}
                found = [a for a in engine.alerts_for(event_id, "deepfake_shield") if a["type"].startswith("content_credentials")]
                check(ROW, moved == {counter: 1} and kinds(found) == ([alert] if alert else []),
                      f"{label}: counted {moved}, alerts {kinds(found)} {found[0]['description'][:160] if found else ''}")

    cases = []
    for kind, (plain, signed, changed) in images.items():
        upper = {"jpg": "JPEG", "png": "PNG"}[kind]
        cases += [(f"{upper} signed by c2patool, untouched", signed, "Trusted", "content_credentials_trusted"),
                  (f"{upper} with one byte changed after signing", changed, "Tampered", "content_credentials_tampered"),
                  (f"{upper} without a credential", plain, "None", None)]
    run("trusted", anchors, cases)
    run("other-anchor", path("other.pem"), [(f"{k.upper()} signed by c2patool, anchor list without its root", v[1], "Untrusted",
                                             "content_credentials_untrusted") for k, v in images.items()])


run_row(ROW, main)
