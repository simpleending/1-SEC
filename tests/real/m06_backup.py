"""M06: restic restore tests reported as documented, and canaries against real encryption.

The throwaway folder holds copies of this repository's documents. It is
encrypted with gpg and openssl, which are ordinary programs, not malware.

Needs: restic, gpg, openssl, ONESEC_BIN.
"""
import datetime
import glob
import json
import os
import shutil
import subprocess
import tempfile
import time

from lib import Engine, check, kinds, run_row, sh, sha256, wait

ROW = "M06"
WORK = tempfile.mkdtemp(prefix="m06-")
DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs")
ENV = dict(os.environ, RESTIC_PASSWORD="throwaway", RESTIC_CACHE_DIR=os.path.join(WORK, "cache"))


def manifest(folder):
    """path -> SHA-256 of every file below folder, canaries aside."""
    out = {}
    for base, _, names in os.walk(folder):
        for name in names:
            if not name.startswith(("!_accounts_backup_", "~zz_payroll_archive_")):
                full = os.path.join(base, name)
                out[os.path.relpath(full, folder)] = sha256(full)
    return out


def restic(repo, *args, ok=True):
    return sh("restic", "-r", repo, *args, env=ENV, check_exit=ok)


def backup(repo, folder, *extra):
    lines = restic(repo, "backup", "--json", *extra, folder).stdout.splitlines()
    snapshot = next(json.loads(x)["snapshot_id"] for x in lines if '"summary"' in x)
    taken = json.loads(restic(repo, "snapshots", "--json", snapshot).stdout)[0]["time"]
    return snapshot, taken


def restore_test(repo, snapshot, folder, expected):
    """Restore one snapshot elsewhere and compare it: what an operator's job does."""
    target = tempfile.mkdtemp(dir=WORK)
    done = restic(repo, "restore", snapshot, "--target", target, "--verify", ok=False)
    restored = manifest(os.path.join(target, folder.lstrip("/")))
    result = "passed" if done.returncode == 0 and restored == expected else "failed"
    at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    print(f"restic restore {snapshot[:8]}: exit {done.returncode}, {len(restored)} of {len(expected)} files, "
          f"identical {restored == expected}: {(done.stderr or '').strip()[-200:]}", flush=True)
    return result, at


def recovery():
    documents = os.path.join(WORK, "documents")
    shutil.copytree(DOCS, documents)
    repo = os.path.join(WORK, "repo")
    restic(repo, "init")
    at_backup = manifest(documents)
    snapshot, taken = backup(repo, documents)
    old_snapshot, old_taken = backup(repo, documents, "--time",
                                     (datetime.datetime.now() - datetime.timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S"))

    with Engine({"ransomware": {}}, folder=tempfile.mkdtemp(dir=WORK)) as engine:
        def summary():
            for module in engine.get("/api/v1/modules")["modules"]:
                if module["name"] == "ransomware":
                    return module["input_summary"]

        def report(label, want, backup_id, backup_at, tested, result, tested_at):
            before = summary()
            engine.send({"type": "backup_status", "source": "restore-test", "summary": label, "details": {
                "asset_id": "documents", "backup_id": backup_id, "restore_test_backup_id": tested,
                "backup_at": backup_at, "restore_test_at": tested_at, "restore_test_result": result}})
            wait(lambda: summary()["samples"] > before["samples"], 20)
            after = summary()
            moved = {k: after[k] - before.get(k, 0) for k in ("reported", "missing", "stale", "unavailable", "inconsistent")
                     if after[k] != before.get(k, 0)}
            check(ROW, moved == {want: 1}, f"{label}: counted {moved}")

        result, at = restore_test(repo, snapshot, documents, at_backup)
        check(ROW, result == "passed", f"a real restic backup and restore of {len(at_backup)} files matches: {result}")
        report("restore that matches", "reported", snapshot, taken, snapshot, result, at)

        with open(os.path.join(documents, "optional-checks.md"), "a") as f:
            f.write("changed after the backup\n")
        result, at = restore_test(repo, snapshot, documents, manifest(documents))
        report("restore that differs from the files it should hold", "unavailable", snapshot, taken, snapshot, result, at)

        report("restore of another snapshot than the backup named", "inconsistent", snapshot, taken, old_snapshot, "passed", at)

        result, at = restore_test(repo, old_snapshot, documents, at_backup)
        report("restore test of a three-day-old backup", "stale", old_snapshot, old_taken, old_snapshot, result, at)

        # Damage the stored data: the restore itself now fails.
        packs = sorted(glob.glob(os.path.join(repo, "data", "*", "*")), key=os.path.getsize)
        for pack in packs:
            os.chmod(pack, 0o600)
            with open(pack, "r+b") as f:
                f.seek(os.path.getsize(pack) // 2)
                f.write(os.urandom(64))
        result, at = restore_test(repo, snapshot, documents, at_backup)
        check(ROW, result == "failed", f"a damaged repository: the restore test says {result}")
        report("restore that fails on a damaged repository", "unavailable", snapshot, taken, snapshot, result, at)
        print(f"note: alerts after the failed and differing restores: {kinds(engine.alerts('ransomware'))}", flush=True)


def canaries():
    folders = {name: os.path.join(WORK, name) for name in ("gpg", "inplace", "stopped", "quiet")}
    for folder in folders.values():
        shutil.copytree(DOCS, folder)
    settings = {"canary_dirs": list(folders.values()), "canary_state_file": os.path.join(WORK, "canary-state.json"), "canary_check_seconds": 1}
    home = tempfile.mkdtemp(dir=WORK)

    def decoys(folder):
        return sorted(glob.glob(os.path.join(folder, "!_accounts_backup_*")) + glob.glob(os.path.join(folder, "~zz_payroll_archive_*")))

    def files(folder):
        return sorted(os.path.join(base, n) for base, _, names in os.walk(folder) for n in names)

    def alerts_in(engine, folder):
        return [a for a in engine.alerts("ransomware", "canary_triggered") if folder + os.sep in a["description"]]

    with Engine({"ransomware": settings}, folder=home) as engine:
        check(ROW, all(len(decoys(f)) == 2 for f in folders.values()),
              f"two decoys created in each folder: {[len(decoys(f)) for f in folders.values()]}")
        status = engine.evidence("ransomware")["canaries"]
        check(ROW, status["Enabled"] and status["Deployed"] == 8, f"engine reports {status['Deployed']} decoys deployed")

        repo = os.path.join(WORK, "quiet-repo")
        restic(repo, "init")
        backup(repo, folders["quiet"])
        time.sleep(3)
        check(ROW, not alerts_in(engine, folders["quiet"]), f"restic only reads the folder: {len(alerts_in(engine, folders['quiet']))} alerts")

        # One program gets one alert, so the text and the status have to name the decoys.
        victims = decoys(folders["gpg"])
        for name in files(folders["gpg"]):
            subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "throwaway",
                            "--symmetric", "--output", name + ".locked", name], check=True, capture_output=True,
                           env=dict(os.environ, GNUPGHOME=home))
            os.remove(name)
        named = lambda: all(any(v in c for c in engine.evidence("ransomware")["canaries"]["Changed"]) for v in victims)
        seen = wait(lambda: alerts_in(engine, folders["gpg"]) and named(), 15)
        found = alerts_in(engine, folders["gpg"])
        check(ROW, seen and 1 <= len(found) <= 2 and all(a["severity"] == "CRITICAL" and "deleted or renamed" in a["description"] for a in found),
              f"gpg encrypted every file and removed the originals: {len(found)} critical decoy alerts")

        victims = decoys(folders["inplace"])
        for name in files(folders["inplace"]):
            done = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-pass", "pass:throwaway", "-in", name],
                                  check=True, capture_output=True)
            with open(name, "wb") as f:
                f.write(done.stdout)
        seen = wait(lambda: alerts_in(engine, folders["inplace"]) and named(), 15)
        found = alerts_in(engine, folders["inplace"])
        check(ROW, seen and 1 <= len(found) <= 2 and all("modified" in a["description"] for a in found),
              f"openssl encrypted every file in place: {len(found)} decoy alerts")

    victims = decoys(folders["stopped"])
    for name in victims:
        done = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-pass", "pass:throwaway", "-in", name], check=True, capture_output=True)
        with open(name, "wb") as f:
            f.write(done.stdout)
    with Engine({"ransomware": settings}, folder=home, name="restarted") as engine:
        found = wait(lambda: alerts_in(engine, folders["stopped"]), 15) or []
        check(ROW, len(found) == 1 and all(v in found[0]["description"] for v in victims) and all("while monitoring was stopped" in a["description"] for a in found),
              f"encrypted while the engine was stopped: {len(found)} decoy alerts after the start")
        check(ROW, not alerts_in(engine, folders["quiet"]), f"the untouched folder stays quiet: {len(alerts_in(engine, folders['quiet']))} alerts")


def main():
    recovery()
    canaries()


run_row(ROW, main)
