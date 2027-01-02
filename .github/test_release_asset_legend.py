"""Offline documentation filename fixture; no verifier or product execution."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def legend_rows(guide):
    section = guide.split("## Release asset legend\n", 1)[1].split("\n## Native archive checks", 1)[0]
    rows = re.findall(r"^\| (Go|Rust|Bundle) \| `([^`]+)` \| ([0-9]+) \|", section, re.M)
    return [(family, pattern, int(count)) for family, pattern, count in rows]


class ReleaseAssetLegend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guide = (ROOT / "docs/release-draft-verification.md").read_text(encoding="utf-8")
        cls.source = (ROOT / ".github/verify_staged_release.py").read_text(encoding="utf-8")
        cls.rows = legend_rows(cls.guide)

    def test_static_inventory_source_matches_legend_contract(self):
        # Inspect only the pure filename inventory syntax. Do not import or run
        # the verifier, archive reader, workflow, or any application.
        root = ast.parse(self.source)
        actual = next(node for node in root.body if isinstance(node, ast.FunctionDef) and node.name == "asset_names")
        expected = ast.parse('''def asset_names(tag):
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid release tag")
    version = tag[1:]
    names = {group: {manifest, manifest + ".sigstore.json"} for group, manifest in
             zip(GROUPS, ("checksums.txt", "rust-checksums.txt", "sidecar-bundle-checksums.txt"))}
    for system, arch in TARGETS:
        windows = system == "windows"
        ext = "zip" if windows else "tar.gz"
        archive = f"1sec_{version}_{system}_{arch}.{ext}"
        names["go"].update((archive, archive + ".sbom.json"))
        names["rust"].add(f"1sec-engine-{system}-{arch}" + (".exe" if windows else ""))
        names["bundles"].add(f"1sec-with-rust_{version}_{system}_{arch}.{ext}")
    for arch, cpu in (("amd64", "x86_64"), ("arm64", "aarch64")):
        names["go"].update((f"1sec_{version}_{arch}.deb", f"1sec-{version}.{cpu}.rpm"))
    return names
''').body[0]
        self.assertEqual(ast.dump(actual), ast.dump(expected))
        self.assertIn('for system in ("linux", "darwin", "windows")', self.source)
        self.assertIn('for arch in ("amd64", "arm64")', self.source)
        self.assertIn('GROUPS = ("go", "rust", "bundles")', self.source)

    def test_fictional_archive_legend_expands_to_exact_inventory(self):
        expected = {family: set() for family in ("Go", "Rust", "Bundle")}
        manifests = {"Go": "checksums.txt", "Rust": "rust-checksums.txt", "Bundle": "sidecar-bundle-checksums.txt"}
        for family, manifest in manifests.items():
            expected[family].update((manifest, manifest + ".sigstore.json"))
        for os in ("linux", "darwin", "windows"):
            for arch in ("amd64", "arm64"):
                ext = "zip" if os == "windows" else "tar.gz"
                exe = ".exe" if os == "windows" else ""
                archive = f"1sec_0.0.0-fixture_{os}_{arch}.{ext}"
                expected["Go"].update((archive, archive + ".sbom.json"))
                expected["Rust"].add(f"1sec-engine-{os}-{arch}{exe}")
                expected["Bundle"].add(f"1sec-with-rust_0.0.0-fixture_{os}_{arch}.{ext}")
        for arch, cpu in (("amd64", "x86_64"), ("arm64", "aarch64")):
            expected["Go"].update((f"1sec_0.0.0-fixture_{arch}.deb", f"1sec-0.0.0-fixture.{cpu}.rpm"))
        actual = {family: set() for family in expected}
        self.assertEqual(len(self.rows), 12)
        for family, pattern, count in self.rows:
            names = set()
            for os in ("linux", "darwin", "windows"):
                for arch in ("amd64", "arm64"):
                    name = pattern.replace("VERSION", "0.0.0-fixture").replace("OS", os).replace("ARCH", arch)
                    name = name.replace("EXT", "zip" if os == "windows" else "tar.gz")
                    name = name.replace("CPU", "x86_64" if arch == "amd64" else "aarch64")
                    name = name.replace("EXE", ".exe" if os == "windows" else "")
                    names.add(name)
            self.assertEqual(len(names), count)
            self.assertFalse(actual[family] & names)
            actual[family].update(names)
        self.assertEqual(actual, expected)
        self.assertEqual({k: len(v) for k, v in actual.items()}, {"Go": 18, "Rust": 8, "Bundle": 8})
        self.assertEqual(len(set.union(*actual.values())), 34)

    def test_legend_retains_evidence_limits(self):
        for phrase in ("Only 12 are complete", "no version field", "not an installer", "not the standalone application", "not establish\nauthenticity", "module health or native execution"):
            self.assertIn(phrase, self.guide)


if __name__ == "__main__":
    unittest.main()
