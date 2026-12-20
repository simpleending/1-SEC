"""Check the selected release identity offline without invoking the installer."""
from pathlib import Path
import re
import shutil
import subprocess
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
        for version, repo in [("v0.5.4", "simpleending/1-sec"), ("v0.6.0", "simpleending/1-SEC")]:
            with self.subTest(version=version):
                output = subprocess.check_output(
                    ["sh", "-c", 'VERSION=$1\n' + selector[0] + '\nprintf %s "$signer_repo"', "test", version],
                    text=True,
                )
                self.assertEqual(output, repo)
