"""Offline release-payload contract. Names are fictional archive members, never programs."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location(
    "release_bundle", Path(__file__).with_name("package-sidecar-bundles.py")
)
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


spec = importlib.util.spec_from_file_location("staged_release", Path(__file__).with_name("verify_staged_release.py"))
staged = importlib.util.module_from_spec(spec)
spec.loader.exec_module(staged)


class StandalonePayload(unittest.TestCase):
    def test_lists_match_the_release_settings(self):
        # A file that only the settings name stops the release after everything is built and signed.
        text = (Path(__file__).parents[1] / ".goreleaser.yaml").read_text("utf-8")
        archives = text.split("\narchives:\n")[1].split("\nchecksum:\n")[0].split("\n    files:\n")[1:]
        named = [{line.strip().removeprefix("- ").removeprefix("src: ") for line in part.split("\n  - id:")[0].splitlines()
                  if line.startswith("      - ")} for part in archives]
        self.assertEqual(len(named), 2)
        for names, linux in zip(named, (False, True)):
            names = {"README.md" if name == "packaging/archive/README.md" else name for name in names}
            self.assertEqual(names, bundle.SUPPORT_FILES | (bundle.LINUX_SUPPORT_FILES if linux else set()))
            self.assertEqual(names, set(staged.INSTALLATION_FILES + (staged.LINUX_INSTALLATION_FILES if linux else ())))

    def test_main_archive_is_not_the_optional_bundle(self):
        # Deliberately independent of the bundler constants: these are the plain
        # archive inputs recorded in the GoReleaser default and linux recipes.
        shared = {"LICENSE", "README.md", "configs/default.yaml", "install.sh", "docs/local-advisory.md",
                  "docs/connect-your-systems.md", "docs/host-check.md", "docs/ai-agents.md",
                  "docs/exposure-inventory.md", "docs/isolate.md", "docs/restore.md"}
        linux = {"docs/openrouter-systemd.md", "docs/direct-advisory-systemd.md",
                 "packaging/systemd/1sec.service", "packaging/systemd/1sec.service.d/20-openrouter-advisory.conf"}
        payload = b"fixture, not executable"
        with tempfile.TemporaryDirectory() as work:
            for system in ("windows", "darwin", "linux"):
                suffix = ".exe" if system == "windows" else ""
                agent, helper = "1sec" + suffix, "1sec-engine" + suffix
                archive = Path(work) / ("fixture.zip" if system == "windows" else "fixture.tar.gz")
                plain = {agent} | shared | (linux if system == "linux" else set())
                expected = {agent} | bundle.SUPPORT_FILES | (bundle.LINUX_SUPPORT_FILES if system == "linux" else set())
                optional = (plain - {"install.sh"}) | {helper, "BUNDLE.md"}

                def write(names):
                    if system == "windows":
                        with zipfile.ZipFile(archive, "w") as out:
                            for name in sorted(names):
                                out.writestr(name, payload)
                    else:
                        with tarfile.open(archive, "w:gz") as out:
                            for name in sorted(names):
                                entry = tarfile.TarInfo(name)
                                entry.size = len(payload)
                                out.addfile(entry, io.BytesIO(payload))

                with self.subTest(system=system, case="standalone"):
                    write(plain)
                    self.assertEqual(bundle.read_archive(archive, expected), dict.fromkeys(plain, payload))
                for label, wrong in (("extra helper", plain | {helper}),
                                     ("missing engine", plain - {agent}),
                                     ("missing support file", plain - {"LICENSE"})):
                    with self.subTest(system=system, case=label):
                        write(wrong)
                        with self.assertRaisesRegex(ValueError, "Unexpected archive contents"):
                            bundle.read_archive(archive, expected)
                with self.subTest(system=system, case="bundle is separate"):
                    write(optional)
                    with self.assertRaisesRegex(ValueError, "Unexpected archive contents"):
                        bundle.read_archive(archive, expected)
                    self.assertEqual(set(bundle.read_archive(archive, optional)), optional)


if __name__ == "__main__":
    unittest.main()
