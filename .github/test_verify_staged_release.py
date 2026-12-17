"""Inert metadata and fixture-directory checks; no GitHub or release tools."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from verify_staged_release import asset_names, draft_id, load_pin, local_assets, match, select_notes, verify


TAG = "v0.5.0"


class ReleaseReadbackTest(unittest.TestCase):
    @staticmethod
    def record():
        return dict(tag_name=TAG, id=9, draft=True, assets=[])

    def test_lists_exact_target_names(self):
        groups = asset_names(TAG)
        self.assertEqual({name: len(items) for name, items in groups.items()},
                         {"go": 14, "rust": 8, "bundles": 8})
        self.assertIn("1sec_0.5.0_windows_arm64.zip.sbom.json", groups["go"])
        self.assertIn("1sec-engine-darwin-amd64", groups["rust"])
        self.assertIn("1sec-with-rust_0.5.0_linux_arm64.tar.gz", groups["bundles"])
        self.assertIn("sidecar-bundle-checksums.txt.sigstore.json", groups["bundles"])
        with self.assertRaisesRegex(ValueError, "Invalid release tag"):
            asset_names("main")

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
