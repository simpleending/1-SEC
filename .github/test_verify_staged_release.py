"""Inert metadata and fixture-directory checks; no GitHub or release tools."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from verify_staged_release import (asset_names, draft_id, load_pin, local_assets, match, select_notes,
                                   verify, verify_packaged_installation)


TAG = "v0.5.0"


class ReleaseReadbackTest(unittest.TestCase):
    @staticmethod
    def record():
        return dict(tag_name=TAG, id=9, draft=True, assets=[])

    def test_lists_exact_target_names(self):
        groups = asset_names(TAG)
        self.assertEqual({name: len(items) for name, items in groups.items()},
                         {"go": 18, "rust": 8, "bundles": 8})
        self.assertIn("1sec_0.5.0_windows_arm64.zip.sbom.json", groups["go"])
        self.assertIn("1sec_0.5.0_arm64.deb", groups["go"])
        self.assertIn("1sec-0.5.0.x86_64.rpm", groups["go"])
        self.assertIn("1sec-engine-darwin-amd64", groups["rust"])
        self.assertIn("1sec-with-rust_0.5.0_linux_arm64.tar.gz", groups["bundles"])
        self.assertIn("sidecar-bundle-checksums.txt.sigstore.json", groups["bundles"])
        with self.assertRaisesRegex(ValueError, "Invalid release tag"):
            asset_names("main")

    def test_archive_documents_match_tagged_source(self):
        # The README in the root of an archive comes from packaging/archive.
        # Exercise the same entry point as draft readback without running any file.
        source = "a" * 40
        shared = ("install.sh", "configs/default.yaml", "README.md", "LICENSE", "docs/local-advisory.md",
                  "docs/connect-your-systems.md", "docs/host-check.md", "docs/ai-agents.md",
                  "docs/exposure-inventory.md", "docs/isolate.md", "docs/restore.md")
        linux = ("docs/openrouter-systemd.md", "docs/direct-advisory-systemd.md",
                 "packaging/systemd/1sec.service",
                 "packaging/systemd/1sec.service.d/20-openrouter-advisory.conf")

        def blob(args):
            self.assertEqual(args[:-1], ["git", "-C", str(root), "cat-file", "blob"])
            self.assertTrue(args[-1].startswith(source + ":"))
            return args[-1].split(":", 1)[1].encode()

        def fixture(path, changed=None):
            files = shared + (linux if "_linux_" in path.name else ())
            contents = {f: ("packaging/archive/README.md" if f == "README.md" else f).encode()
                        for f in files}
            if changed:
                contents[changed] = b"x" * len(contents[changed])
            if path.suffix == ".zip":
                with zipfile.ZipFile(path, "w") as archive:
                    for name, data in contents.items():
                        archive.writestr(name, data)
            else:
                with tarfile.open(path, "w:gz") as archive:
                    for name, data in contents.items():
                        item = tarfile.TarInfo(name)
                        item.size = len(data)
                        archive.addfile(item, io.BytesIO(data))

        with tempfile.TemporaryDirectory() as tmp, patch(
                "verify_staged_release.subprocess.check_output", side_effect=blob):
            root = Path(tmp)
            archives = sorted(root / name for name in asset_names(TAG)["go"]
                              if name.endswith((".zip", ".tar.gz")))
            self.assertEqual(len(archives), 6)
            for path in archives:
                fixture(path)
            verify_packaged_installation(root, TAG, source, root)
            for path in archives:
                for name in ("README.md", "LICENSE", "docs/local-advisory.md", *linux[:2]):
                    if name in linux and "_linux_" not in path.name:
                        continue
                    with self.subTest(archive=path.name, document=name):
                        fixture(path, name)
                        with self.assertRaisesRegex(ValueError, "differs from release source"):
                            verify_packaged_installation(root, TAG, source, root)
                        fixture(path)

    def test_requires_exactly_one_regular_notes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, "exactly one"):
                select_notes(root, TAG)
            first = root / "first-v0.5.0.md"
            first.write_bytes(b"fixture")
            self.assertEqual(select_notes(root, TAG), first)
            second = root / "second-v0.5.0.md"
            second.write_bytes(b"duplicate")
            with self.assertRaisesRegex(ValueError, "exactly one"):
                select_notes(root, TAG)
            second.unlink()
            first.unlink()
            first.mkdir()
            with self.assertRaisesRegex(ValueError, "regular file"):
                select_notes(root, TAG)

    def test_absence_and_duplicates_stay_explicit(self):
        self.assertEqual(match([[], [{"tag_name": "v0.4.37"}]], TAG), [])
        row = self.record()
        self.assertEqual(match([[row], [row]], TAG), [row, row])
        for bad in (None, [], [{}], [[{"draft": False}]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                match(bad, TAG)

    def test_real_draft_identity_required(self):
        for replacement in (dict(draft=False), dict(draft="true"), dict(id=True),
                            dict(tag_name="v0.4.37"), dict(id=0)):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                draft_id(self.record() | replacement, TAG)
        self.assertEqual(draft_id(self.record(), TAG), 9)

    def test_exact_remote_uploaded_set_and_digest(self):
        groups = asset_names(TAG)
        digest = "sha256:" + "f" * 64
        leaves = sorted(set().union(*groups.values()))
        assets = [dict(name=name, state="uploaded", size=7, digest=digest) for name in leaves]
        expected = {a["name"]: (7, digest) for a in assets}
        verify(self.record() | dict(assets=assets), TAG, 9, expected)
        for invalid in (assets[:-1], assets + assets[:1],
                        assets[:-1] + [dict(assets[-1], state="new")],
                        assets[:-1] + [dict(assets[-1], size=8)],
                        assets[:-1] + [dict(assets[-1], digest=None)],
                        assets[:-1] + [dict(assets[-1], digest="sha256:" + "1" * 64)],
                        assets[:-1] + [dict(assets[-1], name="extra.txt")]):
            with self.assertRaises(ValueError):
                verify(self.record() | dict(assets=invalid), TAG, 9, expected)
        with self.assertRaisesRegex(ValueError, "Release identity"):
            verify(self.record() | dict(assets=assets), TAG, 10, expected)

    def test_compares_original_pin_to_equal_length_remote_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            originals = root / "originals"
            originals.mkdir()
            leaf = originals / "asset"
            leaf.write_bytes(b"fixture")
            originals_pin = root / "pin.json"
            originals_pin.write_text(json.dumps(local_assets(originals, {"asset"})), encoding="ascii")
            expected = load_pin(originals_pin, {"asset"})
            id_ = 9
            size, original_digest = expected["asset"]
            asset = dict(name="asset", state="uploaded", size=size, digest=original_digest)
            verify(self.record() | dict(assets=[asset]), TAG, id_, expected)
            leaf.write_bytes(b"spoofed")
            alternate = local_assets(originals, {"asset"})["asset"]
            self.assertEqual(alternate[0], size)
            self.assertNotEqual(alternate[1], original_digest)
            with self.assertRaisesRegex(ValueError, "digest"):
                verify(self.record() | dict(assets=[dict(asset, digest=alternate[1])]), TAG, id_, expected)
            with self.assertRaisesRegex(ValueError, "Unexpected pinned"):
                load_pin(originals_pin, {"different"})

    def test_hashes_only_exact_local_nonempty_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = root / "asset"
            example.write_bytes(b"fixture")
            digest = hashlib.sha256(b"fixture").hexdigest()
            self.assertEqual(local_assets(root, {"asset"}), {"asset": (7, "sha256:" + digest)})
            with self.assertRaisesRegex(ValueError, "Unexpected local asset inventory"):
                local_assets(root, {"asset", "missing"})
            example.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "Invalid local asset"):
                local_assets(root, {"asset"})


if __name__ == "__main__":
    unittest.main()
