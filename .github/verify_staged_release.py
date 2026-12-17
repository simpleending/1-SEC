"""Fail closed on incomplete, changed, or non-draft release assets."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
TARGETS = tuple((system, arch) for system in ("linux", "darwin", "windows")
                for arch in ("amd64", "arm64"))
GROUPS = ("go", "rust", "bundles")


def asset_names(tag):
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
    return names


def select_notes(root, tag):
    matches = sorted(root.glob(f"*-{tag}.md"))
    if len(matches) != 1:
        raise ValueError("Expected exactly one release notes file")
    if not stat.S_ISREG(matches[0].lstat().st_mode):
        raise ValueError("Release notes must be a regular file")
    return matches[0]


def match(pages, tag):
    if not isinstance(pages, list) or not pages:
        raise ValueError("Missing release pages")
    found = []
    for page in pages:
        if not isinstance(page, list):
            raise ValueError("Invalid release page")
        for row in page:
            if not isinstance(row, dict) or not isinstance(row.get("tag_name"), str):
                raise ValueError("Invalid release row")
            if row["tag_name"] == tag:
                found.append(row)
    return found


def draft_id(release, tag):
    if (not isinstance(release, dict) or release.get("tag_name") != tag
            or release.get("draft") is not True
            or type(release.get("id")) is not int or release["id"] <= 0):
        raise ValueError("Expected an exact draft release")
    return release["id"]


def local_assets(path, expected, allow_extra=False):
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Release asset directory is not a directory")
    actual = {entry.name for entry in path.iterdir()}
    if not expected <= actual or not allow_extra and actual != expected:
        raise ValueError("Unexpected local asset inventory")
    results = {}
    for name in sorted(expected):
        leaf = path / name
        check = leaf.lstat()
        if not stat.S_ISREG(check.st_mode) or check.st_size == 0:
            raise ValueError(f"Invalid local asset: {name}")
        with leaf.open("rb") as contents:
            digest = hashlib.file_digest(contents, "sha256").hexdigest()
        results[name] = (check.st_size, "sha256:" + digest)
    return results


def load_pin(path, expected):
    with path.open(encoding="ascii") as stream:
        rows = json.load(stream)
    if not isinstance(rows, dict) or rows.keys() != expected:
        raise ValueError("Unexpected pinned asset inventory")
    result = {}
    for name, entry in rows.items():
        if (not isinstance(entry, list) or len(entry) != 2
                or type(entry[0]) is not int or entry[0] <= 0
                or not isinstance(entry[1], str) or not DIGEST.fullmatch(entry[1])):
            raise ValueError("Invalid pinned asset record")
        result[name] = tuple(entry)
    return result


def verify(release, tag, release_id, expected):
    if draft_id(release, tag) != release_id or not isinstance(release.get("assets"), list):
        raise ValueError("Release identity or asset list changed")
    seen = set()
    for asset in release["assets"]:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            raise ValueError("Invalid remote asset row")
        name = asset["name"]
        if name not in expected or name in seen:
            raise ValueError("Unexpected or duplicate remote asset")
        if (asset.get("state") != "uploaded" or type(asset.get("size")) is not int
                or (asset["size"], asset.get("digest")) != expected[name]):
            raise ValueError(f"Uploaded size, digest, or state mismatch: {name}")
        seen.add(name)
    if seen != expected.keys():
        raise ValueError("Missing remote release assets")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("absent")
    commands.add_parser("draft-id")
    commands.add_parser("check-id").add_argument("release_id", type=int)
    commands.add_parser("notes").add_argument("directory", type=Path)
    for command in ("pin", "verify-originals"):
        original = commands.add_parser(command)
        original.add_argument("group", choices=GROUPS)
        original.add_argument("directory", type=Path)
        original.add_argument("pin", type=Path)
    downloaded = commands.add_parser("verify-downloaded")
    downloaded.add_argument("directory", type=Path)
    downloaded.add_argument("go_pin", type=Path)
    downloaded.add_argument("rust_pin", type=Path)
    final = commands.add_parser("verify")
    final.add_argument("release_id", type=int)
    final.add_argument("pins", type=Path, nargs=len(GROUPS))
    args = parser.parse_args()
    names = asset_names(args.tag)
    if args.command == "notes":
        print(select_notes(args.directory, args.tag))
    elif args.command in ("pin", "verify-originals"):
        expected = names[args.group]
        assets = local_assets(args.directory, expected, allow_extra=args.group == "go")
        if args.command == "pin":
            with args.pin.open("x", encoding="ascii") as stream:
                json.dump(assets, stream, sort_keys=True)
        elif assets != load_pin(args.pin, expected):
            raise ValueError("Original attestation inputs changed")
    elif args.command == "verify-downloaded":
        expected = load_pin(args.go_pin, names["go"]) | load_pin(args.rust_pin, names["rust"])
        if local_assets(args.directory, expected.keys()) != expected:
            raise ValueError("Downloaded assets differ from original attestation inputs")
    elif args.command == "verify":
        expected = {}
        for group, pin in zip(GROUPS, args.pins):
            expected.update(load_pin(pin, names[group]))
        verify(json.load(sys.stdin), args.tag, args.release_id, expected)
        print(f"Verified {len(expected)} uploaded assets; release remains a draft.")
    elif args.command == "check-id":
        if draft_id(json.load(sys.stdin), args.tag) != args.release_id:
            raise ValueError("Release identity changed")
    else:
        found = match(json.load(sys.stdin), args.tag)
        if args.command == "absent":
            if found:
                raise ValueError("A release for this tag already exists; no overwrite")
        else:
            if len(found) != 1:
                raise ValueError("Expected exactly one release for the tag")
            print(draft_id(found[0], args.tag))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as err:
        sys.exit(str(err))
