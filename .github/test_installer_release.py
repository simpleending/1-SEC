"""Check the selected release identity offline without invoking the installer."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleaseIdentity(unittest.TestCase):
    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_installer_signing_identity(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        selector = re.search(r'(?ms)^    case "\$VERSION" in\n +v0\.\[0-5\].*?^    esac$', script)
        self.assertIsNotNone(selector)
        self.assertIn('--certificate-identity "https://github.com/${signer_repo}/.github/workflows/release.yml@refs/tags/${VERSION}"', script)
        self.assertIn('--certificate-oidc-issuer "https://token.actions.githubusercontent.com"', script)
        for version, repo in [("v0.5.4", "simpleending/1-sec"), ("v0.6.1", "simpleending/1-SEC")]:
            with self.subTest(version=version):
                output = subprocess.check_output(
                    ["sh", "-c", 'VERSION=$1\n' + selector[0] + '\nprintf %s "$signer_repo"', "test", version],
                    text=True,
                )
                self.assertEqual(output, repo)

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_upgrade_leaves_no_second_copy(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        part = re.search(r'(?ms)^    if \[ "\$TARGET" != "\$INSTALL_DIR" \] && \[ -e.*?^    fi$', script)
        self.assertIsNotNone(part)
        with tempfile.TemporaryDirectory() as system:
            setup = 'fail() { echo "$1"; exit 1; }; warn() { echo "$1"; }; BINARY=1sec; INSTALL_DIR=$1; TARGET=$2; UPGRADE=$3; '
            def run(target, upgrade):
                return subprocess.run(["sh", "-c", setup + part[0], "test", system, target, upgrade],
                                      capture_output=True, text=True)
            self.assertEqual(run("home/bin", "1").stdout, "")
            (Path(system) / "1sec").touch()
            self.assertEqual(run(system, "1").stdout, "")
            refused, warned = run("home/bin", "1"), run("home/bin", "0")
            self.assertEqual((refused.returncode, warned.returncode), (1, 0))
            self.assertIn("sudo sh -s -- --upgrade", refused.stdout)
            self.assertIn("Another copy", warned.stdout)
            home = Path(system) / "home"
            home.mkdir()
            (home / "1sec").touch()
            self.assertEqual(run(str(home), "1").returncode, 0)  # upgrades the copy in the home folder

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_managed_upgrade_keeps_the_installed_copy_until_exchange(self):
        # Only run the routing fragment against two inert argument recorders.
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        part = re.search(r'(?ms)^    managed=no\n    if \[ "\$OS" = "linux" \]; then\n.*?^    fi$', script)
        self.assertIsNotNone(part)
        setup = """
set -eu
fail() { echo "$1" >&2; exit 1; }
info() { :; }
warn() { :; }
OS=linux BINARY=fixture VERSION=v0.7.1 TARGET=$1 INSTALL_DIR=$2
executable=$3 UPGRADE=$4 VERIFY=$5
export RESPONSE=$6
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate = root / "new copy"
            candidate.write_text("""#!/bin/sh
case "$1" in
    __managed-install-capability)
        echo 1sec-managed-install-v1
        if [ "$RESPONSE" = unsupported ]; then exit 1; fi ;;
    *) echo "$*"
       if [ "$RESPONSE" = failed ]; then exit 1; fi ;;
esac
""", encoding="utf-8")
            candidate.chmod(0o700)
            for scope in ("user", "system"):
                target = root / (scope + " bin")
                target.mkdir()
                (target / ".1sec-managed-install-v1").mkdir()
                old = target / "fixture"
                old.write_text("#!/bin/sh\necho invoked-old >&2\nexit 0\n", encoding="utf-8")
                old.chmod(0o700)
                for upgrade, verify, response in [
                    ("1", "1", "success"), ("1", "1", "failed"), ("1", "1", "unsupported"),
                    ("1", "0", "blocked"), ("0", "1", "blocked"),
                ]:
                    with self.subTest(scope=scope, response=response, upgrade=upgrade):
                        result = subprocess.run([
                            "sh", "-c", setup + part[0] + '\n[ "$managed" = yes ]', "test",
                            target, root / "system bin", candidate, upgrade, verify, response
                        ], capture_output=True, text=True)
                        self.assertNotIn("invoked-old", result.stderr)
                        self.assertEqual(result.returncode == 0, response == "success", result.stderr)
                        expected = f"__managed-install-v1 {scope} --upgrade v0.7.1\n"
                        self.assertEqual(result.stdout, expected if response in ("success", "failed") else "")
                # A fresh install in a new directory must still use the
                # original one-argument protocol, with or without --upgrade.
                fresh = root / ("new " + scope)
                fresh.mkdir()
                for upgrade in ("0", "1"):
                    with self.subTest(scope=scope, fresh=True, upgrade=upgrade):
                        result = subprocess.run([
                            "sh", "-c", setup + part[0] + '\n[ "$managed" = yes ]', "test",
                            fresh, fresh if scope == "system" else target, candidate, upgrade, "1", "success"
                        ], capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout, f"__managed-install-v1 {scope}\n")
