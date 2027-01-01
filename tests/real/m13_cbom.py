"""M13: CycloneDX cryptography inventories written by cbomkit-theia, imported as documented.

Certificates and keys are made here with openssl. The expected counts are read
from the scanner's own file, independently of the engine.

Needs: cbomkit-theia, openssl, docker, ONESEC_BIN.
"""
import datetime
import json
import os
import re
import tempfile

from lib import Engine, check, kinds, run_row, sh, wait

ROW = "M13"
WORK = tempfile.mkdtemp(prefix="m13-")
NGINX = "nginx:1.27.3-alpine@sha256:814a8e88df978ade80e584cc5b333144b9372a8e3c98872d07137dbf3b44d0e4"
ALPINE_35 = "alpine:3.22.1@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
# Public-key algorithms a quantum computer breaks, and ones it does not.
CLASSICAL = re.compile(r"(?<![A-Za-z-])(RSA|RSASSA|RSAES|RSAPSS|ECDSA|ECDH|ECDHE|ECIES|EC|DSA|DH|FFDH|FFDHE|ED25519|ED448|EDDSA|X25519|X448|SECP\d+[RK]1|P-(256|384|521))(?![A-Za-z])", re.I)
POSTQUANTUM = re.compile(r"(ML-?KEM|ML-?DSA|SLH-?DSA|MLKEM|MLDSA)", re.I)


def make_certificates(folder):
    os.makedirs(folder)

    def self_signed(name, *key, days="400"):
        sh("openssl", "req", "-x509", "-nodes", *key, "-keyout", f"{folder}/{name}.key", "-out", f"{folder}/{name}.crt",
           "-days", days, "-subj", f"/CN=onesec-ci-{name}")

    self_signed("rsa2048", "-newkey", "rsa:2048")
    self_signed("ed25519", "-newkey", "ed25519")
    # openssl ca accepts both dates. A certificate that is made for ten days only is
    # not close to its end, so the expiring one is a year old.
    ca = os.path.join(WORK, "ca")
    os.makedirs(ca)
    open(f"{ca}/index.txt", "w").close()
    with open(f"{ca}/ca.cnf", "w") as f:
        f.write(f"[ca]\ndefault_ca=own\n[own]\ndatabase={ca}/index.txt\nnew_certs_dir={ca}\nserial={ca}/serial\n"
                "default_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n")

    def dated(name, start, end, *key):
        sh("openssl", "req", "-new", "-nodes", *key, "-keyout", f"{folder}/{name}.key",
           "-out", f"{ca}/{name}.csr", "-subj", f"/CN=onesec-ci-{name}")
        sh("openssl", "ca", "-batch", "-config", f"{ca}/ca.cnf", "-selfsign", "-keyfile", f"{folder}/{name}.key", "-create_serial",
           "-startdate", start, "-enddate", end, "-in", f"{ca}/{name}.csr", "-out", f"{folder}/{name}.crt", "-notext")

    def day(ahead):
        return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=ahead)).strftime("%y%m%d%H%M%SZ")

    dated("expired", "200101000000Z", "210101000000Z", "-newkey", "rsa:3072")
    dated("expiring", day(-355), day(10), "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
    # A post-quantum certificate needs OpenSSL 3.5, taken from an Alpine image.
    sh("docker", "run", "--rm", "-v", f"{folder}:/out", ALPINE_35, "sh", "-c",
       "apk add -q openssl && openssl req -x509 -nodes -newkey ML-DSA-65 -keyout /out/mldsa.key -out /out/mldsa.crt "
       "-days 400 -subj /CN=onesec-ci-mldsa && chmod 644 /out/mldsa.key")


def scan(out, *args):
    done = sh("cbomkit-theia", *args)
    with open(out, "w") as f:
        f.write(done.stdout)
    return json.loads(done.stdout)


def walk(components):
    for c in components or []:
        yield c
        yield from walk(c.get("components"))


def expected(bom):
    """What the file itself says, counted without the engine."""
    now = datetime.datetime.now(datetime.timezone.utc)
    out = {"types": {}, "expired": 0, "expiring": 0, "undated": 0, "classical": [], "pq": [], "certs": {}}
    for c in walk(bom.get("components")):
        if c.get("type") != "cryptographic-asset":
            continue
        props = c.get("cryptoProperties", {})
        kind = props.get("assetType", "")
        out["types"][kind] = out["types"].get(kind, 0) + 1
        if kind == "certificate":
            end = props.get("certificateProperties", {}).get("notValidAfter", "")
            out["certs"][c.get("name", "")] = end
            if not end:
                out["undated"] += 1
                continue
            end = datetime.datetime.fromisoformat(end.replace("Z", "+00:00"))
            if end <= now:
                out["expired"] += 1
            elif end - now <= datetime.timedelta(days=30):
                out["expiring"] += 1
        elif kind == "algorithm":
            name = c.get("name", "")
            if POSTQUANTUM.search(name):
                out["pq"].append(name)
            elif CLASSICAL.search(name):
                out["classical"].append(name)
    return out


def imported(row, engine, bom, want, label):
    status = engine.evidence("quantum_crypto")["cbom"]
    names = sorted({c.get("name", "") for c in walk(bom.get("components"))
                    if c.get("cryptoProperties", {}).get("assetType") == "algorithm"})
    print(f"{label}: algorithm names in the file: {names}", flush=True)
    check(row, status["SpecVersion"] == bom["specVersion"] and status["AssetsByType"] == want["types"] and status["Unsupported"] == 0
          and not status["LastError"],
          f"{label}: CycloneDX {status['SpecVersion']}, engine counts {status['AssetsByType']}, file holds {want['types']}, "
          f"unsupported {status['Unsupported']} {status['LastError']}")
    check(row, status["QuantumVulnerable"] >= len(want["classical"]) > 0,
          f"{label}: {status['QuantumVulnerable']} quantum-vulnerable; the file names {len(want['classical'])} classical public-key algorithms; "
          f"{status['QuantumSafe']} safe, {status['QuantumUnknown']} unknown, {status['Conflicting']} conflicting")
    check(row, (status["CertificatesExpired"], status["CertificatesExpiring"], status["CertificatesUndated"])
          == (want["expired"], want["expiring"], want["undated"]),
          f"{label}: certificates expired/expiring/undated {status['CertificatesExpired']}/{status['CertificatesExpiring']}/{status['CertificatesUndated']}, "
          f"file says {want['expired']}/{want['expiring']}/{want['undated']}")


def summaries(engine):
    return engine.alerts("quantum_crypto", "cbom_summary")


def main():
    pki = os.path.join(WORK, "pki")
    make_certificates(pki)
    live = os.path.join(WORK, "cbom.json")

    for spec in ("1.6", "1.7"):
        bom = scan(os.path.join(WORK, f"dir-{spec}.json"), "dir", pki, "--spec-version", spec)
        want = expected(bom)
        print(f"certificates in the {spec} file: {want['certs']}", flush=True)
        check(ROW, want["expired"] == 1 and want["expiring"] == 1 and len(want["certs"]) >= 5 and want["pq"],
              f"scanner output {spec} holds the certificates made here: expired {want['expired']}, expiring {want['expiring']}, "
              f"{len(want['certs'])} certificates, post-quantum {sorted(set(want['pq']))}")
        os.replace(os.path.join(WORK, f"dir-{spec}.json"), live)
        settings = {"cbom": {"file": live, "certificate_expiring_days": 30, "stale_after_days": 90, "check_seconds": 1}}
        with Engine({"quantum_crypto": settings}, folder=tempfile.mkdtemp(dir=WORK)) as engine:
            imported(ROW, engine, bom, want, f"folder scan {spec}")
            status = engine.evidence("quantum_crypto")["cbom"]
            check(ROW, status["AgeKnown"] and not status["Stale"], f"folder scan {spec}: age known {status['AgeKnown']}, stale {status['Stale']}")
            found = wait(lambda: summaries(engine), 20)
            check(ROW, len(found) == 1 and found[0]["severity"] == "MEDIUM",
                  f"folder scan {spec}: summary alert {[(a['severity'], a['description'][-200:]) for a in found]}")

            if spec == "1.7":
                image = scan(os.path.join(WORK, "image.json"), "image", NGINX)
                os.replace(os.path.join(WORK, "image.json"), live)
                wanted = expected(image)
                wait(lambda: len(summaries(engine)) == 2, 30)
                check(ROW, len(summaries(engine)) == 2, f"a new scan renamed over the file is reported again: {len(summaries(engine))} summaries")
                imported(ROW, engine, image, wanted, "nginx image scan")

                before = engine.evidence("quantum_crypto")["cbom"]
                with open(live + ".part", "w") as f:
                    f.write(json.dumps(image)[:2000])
                os.replace(live + ".part", live)
                wait(lambda: engine.alerts("quantum_crypto", "cbom_reload_failed"), 20)
                after = engine.evidence("quantum_crypto")["cbom"]
                check(ROW, after["LastError"] and after["AssetsByType"] == before["AssetsByType"]
                      and engine.alerts("quantum_crypto", "cbom_reload_failed"),
                      f"a cut-off copy: alerts {kinds(engine.alerts('quantum_crypto'))}, last good counts kept: {after['AssetsByType']}")


run_row(ROW, main)
