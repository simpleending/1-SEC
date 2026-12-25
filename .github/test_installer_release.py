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
