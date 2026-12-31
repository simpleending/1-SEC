"""Upgrade, roll back and remove an archive copy without losing local data.

Usage: check_upgrade.py OLD_ARCHIVE NEW_ARCHIVE

Both programs run from a temporary folder, on loopback, with dry run on. The
checks replace the program by hand. They do not use the updater or install.sh.
"""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

EXE = "1sec.exe" if os.name == "nt" else "1sec"
NOTE = "kept across versions"


def require(ok, message):
    if not ok:
        raise SystemExit(f"FAILED: {message}")


def unpack(archive, folder):
    folder.mkdir()
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(folder)
    else:
        with tarfile.open(archive) as bundle:
            bundle.extractall(folder, filter="data")
    return folder


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Trial:
    def __init__(self, old, new, root):
        self.root, self.home = root, root / "home"
        self.home.mkdir()
        self.old = unpack(old, root / "old") / EXE
        self.new = unpack(new, root / "new") / EXE
        self.app = unpack(new, root / "app")
        self.env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR", "PATH"}}
        for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR"):
            self.env[key] = str(self.home)
        self.env.update(ONESEC_NO_UPDATE="1", ONESEC_API_KEY=secrets.token_hex(24), ONESEC_HOST="127.0.0.1",
                        ONESEC_PORT="21780", NO_COLOR="1")
        self.config = self.app / "trial.yaml"
        self.config.write_text(self.settings(), "utf-8")
        self.config.chmod(0o600)

    def settings(self):
        text = (self.app / "configs/default.yaml").read_text("utf-8")
        for before, after in ((" port: 1780", " port: 21780"), ("127.0.0.1:4222", "127.0.0.1:24222"),
                              (" port: 4222", " port: 24222"), ("  # delivery_dir:", "  delivery_dir:"),
                              ("  # review_dir:", "  review_dir:")):
            require(text.count(before) == 1, f"default settings changed near {before!r}")
            text = text.replace(before, after)
        require("  dry_run: true" in text and "dry_run: false" not in text, "dry run is not the default")
        return text

    def run(self, *args, check=True, stdin=None, program=None):
        program = program or self.app / EXE
        done = subprocess.run([str(program), *map(str, args)], cwd=program.parent, env=self.env, input=stdin,
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        require(not check or done.returncode == 0, f"{args}: {(done.stdout + done.stderr)[-600:]}")
        return done

    def alerts(self):
        found = json.loads(self.run("alerts", "--json", "--limit", "500").stdout)
        rows = found if isinstance(found, list) else found.get("alerts") or []
        return {row["id"]: row for row in rows}

    def stage(self, name, program, review=False):
        """Start one version on the shared data, add an alert and stop it."""
        staged = self.root / "staged"
        shutil.copy2(program, staged)
        staged.chmod(0o700)
        for attempt in range(20):
            try:
                os.replace(staged, self.app / EXE)
                break
            except PermissionError:  # Windows may still hold a program that just ended
                if attempt == 19:
                    raise
                time.sleep(1)
        log = self.root / f"{name}.log"
        with log.open("wb") as sink:
            engine = subprocess.Popen([str(self.app / EXE), "up", "--config", "trial.yaml", "--no-color", "-q"],
                                      cwd=self.app, env=self.env, stdout=sink, stderr=sink)
            try:
                end = time.monotonic() + 60
                while self.run("status", "--json", check=False).returncode:
                    require(engine.poll() is None and time.monotonic() < end,
                            f"{name} did not start: {log.read_text('utf-8', 'replace')[-1500:]}")
                    time.sleep(0.25)
                mode = json.loads(self.run("enforce", "status", "--format", "json").stdout)
                require(mode.get("dry_run") is True, f"{name}: dry run is off")
                first = self.alerts()
                self.run("events", stdin=json.dumps({
                    "type": "http_request", "source": "trial", "module": "injection_shield", "severity": "MEDIUM",
                    "summary": name, "source_ip": "203.0.113.7", "details": {"path": "/items", "query": "id=1"}}))
                while not set(self.alerts()) - set(first):
                    require(time.monotonic() < end, f"{name}: no new alert")
                    time.sleep(0.25)
                time.sleep(1)
                if review:
                    self.reviewed = sorted(self.alerts())[0]
                    self.run("alerts", "ack", self.reviewed, "--note", NOTE)
                notes = self.run("alerts", "reviews", "--json").stdout
                last = self.alerts()
                self.run("stop")
                require(engine.wait(30) == 0, f"{name}: stopped with exit {engine.returncode}")
            finally:
                if engine.poll() is None:
                    engine.kill()
                    engine.wait()
        require(NOTE in notes, f"{name}: the review note is missing")
        require(last[self.reviewed]["status"] == "ACKNOWLEDGED", f"{name}: the review status changed")
        print(f"{name}: {len(first)} alerts at start, {len(last)} at the end")
        return set(first), set(last)

    def check(self):
        print("from", self.run("--version", program=self.old).stdout.strip())
        print("to", self.run("--version", program=self.new).stdout.strip())
        self.run("config", "--validate", "--config", "configs/default.yaml", program=self.new)
        sample = json.loads(self.run("self-test", "--json", program=self.new).stdout)
        require(sample == {"scope": "offline", "modules_started": 16, "passed": True}, f"self-test: {sample}")
        settings = digest(self.config)

        _, before = self.stage("old", self.old, review=True)
        shutil.copytree(self.app / "data", self.root / "backup")
        start, upgraded = self.stage("upgrade", self.new)
        require(before <= start, "the upgrade lost alerts")
        start, rolled = self.stage("rollback", self.old)
        require(upgraded <= start, "the rollback lost alerts")
        shutil.move(self.app / "data", self.root / "newer-data")
        shutil.copytree(self.root / "backup", self.app / "data")
        start, restored = self.stage("restored-backup", self.old)
        require(before <= start and not start & ((upgraded | rolled) - before), "the backup did not restore cleanly")
        start, _ = self.stage("second-upgrade", self.new)
        require(restored <= start, "the second upgrade lost alerts")
        require(settings == digest(self.config), "the settings file changed")

        files = lambda: {str(p.relative_to(self.app)): digest(p) for p in self.app.rglob("*") if p.is_file()}
        kept = files()
        self.run("uninstall", "--archive-dir", self.app, program=self.new)
        require(kept == files(), "the removal preview changed files")
        self.run("uninstall", "--archive-dir", self.app, "--apply", "--confirm", program=self.new)
        del kept[EXE]
        require(kept == files(), "removal changed more than the program file")
        print("upgrade, rollback, restore and removal kept settings, alerts and reviews")


if __name__ == "__main__":
    # Each engine was seen to stop. Windows may still hold a program that just ended.
    with tempfile.TemporaryDirectory(prefix="1sec-upgrade-", ignore_cleanup_errors=True) as folder:
        Trial(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(folder).resolve()).check()
