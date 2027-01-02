"""Fail closed on incomplete, changed, or non-draft release assets."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tomllib
import zipfile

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
    for arch, cpu in (("amd64", "x86_64"), ("arm64", "aarch64")):
        names["go"].update((f"1sec_{version}_{arch}.deb", f"1sec-{version}.{cpu}.rpm"))
    return names


def verify_source_version(root, tag):
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid release tag")
    expected = tag[1:]
    go_main = (root / "cmd/1sec/main.go").read_text("utf-8")
    go_versions = re.findall(r'^\s*version\s*=\s*"([^"]+)"\s*$', go_main, re.MULTILINE)
    if go_versions != [expected]:
        raise ValueError("Go source version does not match release tag")
    rust_root = root / "rust/1sec-engine"
    rust_package = tomllib.loads((rust_root / "Cargo.toml").read_text("utf-8")).get("package", {})
    if rust_package.get("name") != "onesec-engine" or rust_package.get("version") != expected:
        raise ValueError("Rust package version does not match release tag")
    lock_packages = tomllib.loads((rust_root / "Cargo.lock").read_text("utf-8")).get("package", [])
    rust_versions = [leaf.get("version") for leaf in lock_packages
                     if leaf.get("name") == "onesec-engine" and leaf.get("source") is None]
    if rust_versions != [expected]:
        raise ValueError("Rust lock file version does not match release tag")

def verify_linux_runtime(root, tag, source, banner, metadata):
    """Verify the executable smoke in a tagged release, not a tagless preview."""
    if not TAG.fullmatch(tag) or not re.fullmatch(r"[0-9a-f]{40}", source, re.ASCII):
        raise ValueError("Expected an exact release tag and full peeled commit")
    versions = re.findall(r"^go[ \t]+([0-9]+\.[0-9]+\.[0-9]+)[ \t]*$",
                          (root / "go.mod").read_text("utf-8"), re.MULTILINE | re.ASCII)
    if len(versions) != 1:
        raise ValueError("Expected one exact Go compiler version in go.mod")
    compiler = "go" + versions[0]
    version = re.fullmatch(
        rf"1sec {re.escape(tag)} \(([0-9a-f]{{7,40}})\) built "
        rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}Z "
        rf"{re.escape(compiler)} linux/amd64", banner.rstrip("\r\n"), re.ASCII)
    if version is None or not source.startswith(version[1]):
        raise ValueError("Linux release banner does not match the tag, commit, compiler and target")

    lines = metadata.splitlines()
    if not lines or not lines[0].endswith(": " + compiler):
        raise ValueError("Linux build metadata does not match the Go compiler")
    paths = [line.removeprefix("\tpath\t") for line in lines[1:] if line.startswith("\tpath\t")]
    if paths != ["github.com/1sec-project/1sec/cmd/1sec"]:
        raise ValueError("Linux build metadata does not identify the 1sec program")
    settings = {}
    for line in lines[1:]:
        if line.startswith("\tbuild\t"):
            key, sep, value = line.removeprefix("\tbuild\t").partition("=")
            if not key or not sep or key in settings:
                raise ValueError("Invalid or duplicate Linux build setting")
            settings[key] = value
    expected = {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "-trimpath": "true",
                "vcs": "git", "vcs.revision": source, "vcs.modified": "false"}
    for key, value in expected.items():
        if settings.get(key) != value:
            raise ValueError(f"Linux build metadata does not match {key}")


# Compare the shipped files to the peeled commit. Only the README is renamed.
INSTALLATION_FILES = ("install.sh", "configs/default.yaml", "README.md", "LICENSE", "docs/local-advisory.md",
                      "docs/connect-your-systems.md", "docs/host-check.md", "docs/ai-agents.md",
                      "docs/exposure-inventory.md", "docs/isolate.md", "docs/restore.md")
LINUX_INSTALLATION_FILES = (
    "docs/openrouter-systemd.md", "docs/direct-advisory-systemd.md",
    "packaging/systemd/1sec.service",
    "packaging/systemd/1sec.service.d/20-openrouter-advisory.conf",
)


def verify_install_archive(path, expected):
    def required_members(entries, get_name):
        selected = {}
        for entry in entries:
            name = get_name(entry)
            if name not in expected:
                continue
            if name in selected:
                raise ValueError(f"Duplicate packaged installation file: {path.name}: {name}")
            selected[name] = entry
        if selected.keys() != expected.keys():
            raise ValueError(f"Missing packaged installation files: {path.name}")
        return selected

    def check(name, size, read):
        if size != len(expected[name]) or read(size + 1) != expected[name]:
            raise ValueError(f"Packaged installation file differs from release source: {path.name}: {name}")

    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for name, entry in required_members(archive.infolist(), lambda row: row.filename).items():
                unix_kind = stat.S_IFMT(entry.external_attr >> 16)
                if entry.is_dir() or unix_kind not in (0, stat.S_IFREG):
                    raise ValueError(f"Non-file packaged installation entry: {path.name}: {name}")
                with archive.open(entry) as stream:
                    check(name, entry.file_size, stream.read)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for name, entry in required_members(archive.getmembers(), lambda row: row.name).items():
                if not entry.isfile():
                    raise ValueError(f"Non-file packaged installation entry: {path.name}: {name}")
                with archive.extractfile(entry) as stream:
                    check(name, entry.size, stream.read)


def verify_packaged_installation(root, tag, source, directory):
    if not TAG.fullmatch(tag) or not re.fullmatch(r"[0-9a-f]{40}", source, re.ASCII):
        raise ValueError("Expected an exact release tag and full peeled commit")
    files = {}
    for leaf in (*INSTALLATION_FILES, *LINUX_INSTALLATION_FILES):
        origin = "packaging/archive/README.md" if leaf == "README.md" else leaf
        files[leaf] = subprocess.check_output(
            ["git", "-C", str(root), "cat-file", "blob", f"{source}:{origin}"])
    for system, arch in TARGETS:
        extension = "zip" if system == "windows" else "tar.gz"
        members = INSTALLATION_FILES + (LINUX_INSTALLATION_FILES if system == "linux" else ())
        path = directory / f"1sec_{tag[1:]}_{system}_{arch}.{extension}"
        verify_install_archive(path, {name: files[name] for name in members})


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
    commands.add_parser("source-version").add_argument("directory", type=Path)
    runtime = commands.add_parser("verify-linux-runtime")
    runtime.add_argument("source_directory", type=Path)
    runtime.add_argument("source_commit")
    runtime.add_argument("banner", type=Path)
    runtime.add_argument("metadata", type=Path)
    packaging = commands.add_parser("verify-packaged-installation")
    packaging.add_argument("source_directory", type=Path)
    packaging.add_argument("source_commit")
    packaging.add_argument("directory", type=Path)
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
    elif args.command == "source-version":
        verify_source_version(args.directory, args.tag)
        print(f"Go and Rust source versions match {args.tag}.")
    elif args.command == "verify-linux-runtime":
        verify_linux_runtime(args.source_directory, args.tag, args.source_commit,
                             args.banner.read_text("utf-8"), args.metadata.read_text("utf-8"))
        print("Verified Linux amd64 executable identity.")
    elif args.command == "verify-packaged-installation":
        verify_packaged_installation(args.source_directory, args.tag, args.source_commit, args.directory)
        print("Verified packaged documentation, license, installer and service files against the release commit.")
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
