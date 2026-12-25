"""Local Helm rendering checks. These never contact a cluster or a registry."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm"
HELM = shutil.which("helm")


class ImageSelection(unittest.TestCase):
    def test_chart_version(self):
        version = re.search(r'(?m)^version = "([^"]+)"', (ROOT / "rust/1sec-engine/Cargo.toml").read_text()).group(1)
        self.assertIn(f'appVersion: "{version}"', (CHART / "Chart.yaml").read_text().splitlines())

    @unittest.skipUnless(HELM, "requires local Helm")
    def test_render(self):
        digest = "sha256:" + "a" * 64
        repo = "registry.example.invalid/team/agent"
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "WINDIR", "PATH")}
            env.update(HOME=home, USERPROFILE=home, HELM_CONFIG_HOME=home, HELM_DATA_HOME=home,
                       HELM_CACHE_HOME=home, KUBECONFIG=str(Path(home) / "unused"))
            for selection, expected in [
                ([], None),
                (["tag=latest"], None),
                (["tag=bad/name"], None),
                (["digest=sha256:abc"], None),
                (["tag=custom", "digest=" + digest], None),
                (["repository=" + repo, "tag=custom"], repo + ":custom"),
                (["tag=0.6.1"], "ghcr.io/simpleending/1-sec:0.6.1"),
                (["tag=0.6.5"], "ghcr.io/simpleending/1-sec:0.6.5"),
                (["repository=" + repo, "digest=" + digest], repo + "@" + digest),
            ]:
                with self.subTest(selection=selection):
                    cmd = [HELM, "template", "review", str(CHART), "--show-only", "templates/deployment.yaml"]
                    for value in selection:
                        cmd += ["--set-string", "image." + value]
                    result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
                    if expected is None:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("image.", result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(re.findall(r'(?m)^\s+image: "(.+)"$', result.stdout), [expected])

    @unittest.skipUnless(HELM, "requires local Helm")
    def test_one_engine_owns_the_stored_events(self):
        def render(*values):
            with tempfile.TemporaryDirectory() as home:
                env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "WINDIR", "PATH")}
                env.update(HOME=home, USERPROFILE=home, HELM_CONFIG_HOME=home, HELM_DATA_HOME=home,
                           HELM_CACHE_HOME=home, KUBECONFIG=str(Path(home) / "unused"))
                cmd = [HELM, "template", "review", str(CHART), "--set-string", "image.tag=custom"]
                for value in values:
                    cmd += ["--set", value]
                return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)

        plain = render()
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertIn("type: Recreate", plain.stdout)
        self.assertRegex(plain.stdout, r"dry_run: true")
        self.assertRegex(plain.stdout, r"syslog:\n\s+enabled: false")
        self.assertIn("replicaCount", render("replicaCount=2").stderr)
        several = render("replicaCount=2", "persistence.enabled=false", "syslog.enabled=true")
        self.assertEqual(several.returncode, 0, several.stderr)
        self.assertNotIn("Recreate", several.stdout)
        self.assertRegex(several.stdout, r"syslog:\n\s+enabled: true\n\s+protocol: \"both\"")
        older = render("syslog=null")  # helm upgrade --reuse-values from a chart without this setting
        self.assertEqual((older.returncode, older.stdout), (0, plain.stdout), older.stderr)


if __name__ == "__main__":
    unittest.main()
