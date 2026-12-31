"""M05: SLSA provenance signed by cosign with keys made here, checked by the engine.

Needs: cosign2 and cosign3 on PATH, ONESEC_BIN.
"""
import base64
import json
import os
import shutil
import subprocess
import tarfile
import tempfile

from lib import BIN, Engine, check, kinds, run_row, sh, sha256, wait

ROW = "M05-provenance"
REPO = "https://github.com/" + os.environ.get("GITHUB_REPOSITORY", "simpleending/1-SEC")
REF = os.environ.get("GITHUB_REF", "refs/heads/main")
COMMIT = os.environ.get("GITHUB_SHA", "0" * 40)
BUILDER = REPO + "/.github/workflows/real-inputs.yml"
WORK = tempfile.mkdtemp(prefix="m05-")
ENV = dict(os.environ, COSIGN_PASSWORD="")


def path(name):
    return os.path.join(WORK, name)


def build(name, *members):
    """A release archive of files built on this runner."""
    with tarfile.open(path(name), "w:gz") as archive:
        for member in members:
            archive.add(member, arcname=os.path.basename(member))
    return path(name)


def predicate_v1(builder=BUILDER, repo=REPO):
    return {
        "buildDefinition": {
            "buildType": REPO + "/tests/real@v1",
            "externalParameters": {"workflow": {"repository": repo, "ref": REF, "path": ".github/workflows/real-inputs.yml"}},
            "resolvedDependencies": [{"uri": f"git+{repo}@{REF}", "digest": {"gitCommit": COMMIT}}],
        },
        "runDetails": {"builder": {"id": builder}},
    }


def predicate_v02(builder=BUILDER, repo=REPO):
    return {
        "builder": {"id": builder},
        "buildType": REPO + "/tests/real@v1",
        "invocation": {"configSource": {"uri": f"git+{repo}@{REF}", "digest": {"sha1": COMMIT}}},
    }


def keypair(name):
    sh("cosign2", "generate-key-pair", "--output-key-prefix", path(name), env=ENV)
    return path(name + ".key"), path(name + ".pub")


def sign(artifact, key, pub, kind, predicate, out):
    """cosign 2 writes the DSSE envelope as the signature; cosign must accept it too."""
    with open(path(out + ".predicate.json"), "w") as f:
        json.dump(predicate, f)
    sh("cosign2", "attest-blob", "--key", key, "--type", kind, "--predicate", path(out + ".predicate.json"),
       "--tlog-upload=false", "--output-signature", path(out), "--yes", artifact, env=ENV)
    sh("cosign2", "verify-blob-attestation", "--key", pub, "--type", kind, "--signature", path(out),
       "--insecure-ignore-tlog=true", artifact, env=ENV)
    with open(path(out)) as f:
        return f.read().strip()


def sign_v3(artifact, key, pub, kind, predicate, out):
    """cosign 3 writes a Sigstore bundle; its dsseEnvelope field is the envelope."""
    with open(path(out + ".predicate.json"), "w") as f:
        json.dump(predicate, f)
    sh("cosign3", "attest-blob", "--key", key, "--type", kind, "--predicate", path(out + ".predicate.json"),
       "--use-signing-config=false", "--tlog-upload=false", "--bundle", path(out), "--yes", artifact, env=ENV)
    sh("cosign3", "verify-blob-attestation", "--key", pub, "--type", kind, "--bundle", path(out),
       "--insecure-ignore-tlog=true", artifact, env=ENV)
    with open(path(out)) as f:
        return json.dumps(json.load(f)["dsseEnvelope"])


def statement(envelope):
    return json.loads(base64.b64decode(json.loads(envelope)["payload"]))


def main():
    for tool in ("cosign2", "cosign3"):
        version = sh(tool, "version", env=ENV)
        line = next(x for x in (version.stdout + version.stderr).splitlines() if "GitVersion" in x)
        print(f"{tool}: {line.split()[-1]}", flush=True)

    good = build("myapp-1.0.0.tgz", BIN)
    other = build("myapp-1.0.1.tgz", BIN, __file__)
    os.mkdir(path("changed"))
    changed = shutil.copy(good, path("changed/myapp-1.0.0.tgz"))
    with open(changed, "ab") as f:
        f.write(b"\0")

    key, pub = keypair("builder")
    other_key, other_pub = keypair("stranger")

    v02 = sign(good, key, pub, "slsaprovenance02", predicate_v02(), "good02.json")
    wrong_builder = sign(good, key, pub, "slsaprovenance02", predicate_v02(builder="https://ci.example/unknown@v1"), "builder.json")
    wrong_repo = sign(good, key, pub, "slsaprovenance02", predicate_v02(repo="https://github.com/someone-else/fork"), "repo.json")
    wrong_key = sign(good, other_key, other_pub, "slsaprovenance02", predicate_v02(), "stranger.json")
    v1 = sign(good, key, pub, "slsaprovenance1", predicate_v1(), "good1.json")
    v1_cosign3 = sign_v3(good, key, pub, "slsaprovenance1", predicate_v1(), "bundle1.json")
    v02_cosign3 = sign_v3(good, key, pub, "slsaprovenance02", predicate_v02(), "bundle02.json")
    for name, envelope in (("cosign2 v0.2", v02), ("cosign2 v1", v1), ("cosign3 v1", v1_cosign3), ("cosign3 v0.2", v02_cosign3)):
        st = statement(envelope)
        print(f"{name}: _type={st['_type']} predicateType={st['predicateType']}", flush=True)

    # A statement changed after signing: it now names the changed file.
    altered = json.loads(v02)
    body = statement(v02)
    body["subject"][0]["digest"]["sha256"] = sha256(changed)
    altered["payload"] = base64.b64encode(json.dumps(body).encode()).decode()
    altered = json.dumps(altered)

    settings = {"provenance_verification": {
        "public_keys": [pub],
        "policies": [{"artifact": "myapp-*.tgz", "builder_id": BUILDER, "source_uri": REPO}],
    }}
    with Engine({"supply_chain": settings}, folder=WORK) as engine:
        def stats():
            return engine.evidence("supply_chain")["build_provenance"]

        def total(s):
            return s["Verified"] + s["SignatureInvalid"] + s["PolicyMismatch"] + s["Unverifiable"]

        def case(label, envelope, artifact, want, alert, name=None, row=ROW):
            before = stats()
            details = {"artifact_name": name or os.path.basename(artifact), "artifact_digest": sha256(artifact)}
            if envelope is not None:
                details["provenance"] = envelope
            event = engine.send({"type": "build_artifact", "source": "ci", "summary": label, "details": details})
            wait(lambda: total(stats()) > total(before), 30)
            if alert:
                wait(lambda: any(a["type"].startswith("provenance_") for a in engine.alerts_for(event, "supply_chain")), 15)
            after = stats()
            moved = {k: after[k] - before[k] for k in ("Verified", "SignatureInvalid", "PolicyMismatch", "Unverifiable") if after[k] != before[k]}
            raised = [a for a in engine.alerts_for(event, "supply_chain") if a["type"].startswith("provenance_")]
            why = "; ".join(a["description"] for a in raised)[:260]
            ok = moved == {want: 1} and kinds(raised) == ([alert] if alert else [])
            check(row, ok, f"{label}: counted {moved}, alerts {kinds(raised)} {why}")

        case("cosign 2 SLSA v0.2, right file, builder, source and key", v02, good, "Verified", None)
        case("cosign 3 SLSA v0.2 bundle envelope", v02_cosign3, good, "Verified", None)
        case("cosign 2 SLSA v1 (--type slsaprovenance1) that cosign itself verifies", v1, good, "Verified", None, row=ROW + "-slsa1")
        case("cosign 3 SLSA v1 bundle envelope that cosign itself verifies", v1_cosign3, good, "Verified", None, row=ROW + "-slsa1")
        case("wrong file: same name, one byte more", v02, changed, "PolicyMismatch", "provenance_policy_mismatch")
        case("wrong file: another release name", v02, other, "PolicyMismatch", "provenance_policy_mismatch")
        case("wrong builder, right key", wrong_builder, good, "PolicyMismatch", "provenance_policy_mismatch")
        case("wrong source repository, right key", wrong_repo, good, "PolicyMismatch", "provenance_policy_mismatch")
        case("wrong key", wrong_key, good, "SignatureInvalid", "provenance_signature_invalid")
        case("statement changed after signing", altered, changed, "SignatureInvalid", "provenance_signature_invalid")
        case("no provenance", None, good, "Unverifiable", "provenance_unverifiable")


run_row(ROW, main)
