"""Bundle the verified main archive and matching Rust asset for each target."""

import gzip
import hashlib
import io
import re
import stat
import struct
import sys
import tarfile
import zipfile
from pathlib import Path


TARGET_MACHINES = {
    "darwin": {"amd64": 0x01000007, "arm64": 0x0100000C},  # Mach-O CPU type
    "linux": {"amd64": 62, "arm64": 183},                   # ELF e_machine
    "windows": {"amd64": 0x8664, "arm64": 0xAA64},          # PE COFF machine
}
SUPPORT_FILES = {
    "LICENSE", "README.md", "configs/default.yaml", "install.sh", "docs/local-advisory.md",
    "docs/connect-your-systems.md", "docs/host-check.md", "docs/ai-agents.md",
    "docs/exposure-inventory.md", "docs/isolate.md", "docs/restore.md",
}
LINUX_SUPPORT_FILES = {
    "docs/openrouter-systemd.md",
    "docs/direct-advisory-systemd.md",
    "packaging/systemd/1sec.service",
    "packaging/systemd/1sec.service.d/20-openrouter-advisory.conf",
}
RUST_ENABLED = rb"(?m)(^rust_engine:[ \t]*\r?\n[ \t]+enabled:[ \t]*)false(?=[ \t]*(?:\r?$|#))"
BUNDLE_GUIDE = b"""# Run 1-SEC with Rust scanning

Extract the archive into its own directory and open a terminal there.

- Linux or macOS: run `./1sec up`.
- Windows PowerShell: run `.\x5c1sec.exe up`.

The included configuration enables Rust scanning. The main engine launches
the adjacent Rust executable and connects it to the embedded broker.
The portable scanner processes supplied telemetry. Native packet capture
requires a separate build with packet-capture support.

If upgrading an existing installation, preserve its private data and config.
Keep the two matching executables together and set `rust_engine.enabled: true`
in your existing configuration.
"""


def signed_hashes(path):
    return {
        name: digest
        for line in path.read_text(encoding="ascii").splitlines()
        for digest, name in [line.split(maxsplit=1)]
    }


def verify_input(path, hashes):
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != hashes.get(path.name):
            raise ValueError(f"Input does not match its signed manifest: {path.name}")


def verify_executable_target(data, system, arch, label):
    """Check the 64-bit image header without launching or certifying the binary."""
    expected = TARGET_MACHINES[system][arch]
    matches = False
    if system == "linux" and len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01":
        kind, machine, version, entry = struct.unpack_from("<HHIQ", data, 16)
        # ET_EXEC for a fixed image; ET_DYN with an entry point for PIE.
        matches = machine == expected and kind in (2, 3) and version == 1 and entry != 0
    elif system == "darwin" and len(data) >= 32 and data[:4] == b"\xcf\xfa\xed\xfe":
        machine, _, kind = struct.unpack_from("<III", data, 4)
        matches = machine == expected and kind == 2  # Thin Mach-O MH_EXECUTE.
    elif system == "windows" and len(data) >= 64 and data[:2] == b"MZ":
        offset = struct.unpack_from("<I", data, 60)[0]
        if 64 <= offset <= len(data) - 26 and data[offset:offset + 4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", data, offset + 4)[0]
            size, flags, magic = struct.unpack_from("<HHH", data, offset + 20)
            matches = (
                machine == expected and magic == 0x020B  # PE32+
                and 112 <= size <= len(data) - offset - 24
                and flags & 0x2002 == 0x0002              # Executable image, not DLL.
            )
    if not matches:
        raise ValueError(f"Executable header does not match {system}/{arch}: {label}")


def read_archive(path, expected):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if sorted(entry.filename for entry in entries) != sorted(expected):
                raise ValueError(f"Unexpected archive contents: {path.name}")
            if any(stat.S_ISLNK(entry.external_attr >> 16) for entry in entries):
                raise ValueError(f"Symlink in archive: {path.name}")
            return {entry.filename: archive.read(entry) for entry in entries}

    with tarfile.open(path, "r:gz") as archive:
        entries = archive.getmembers()
        if sorted(entry.name for entry in entries) != sorted(expected):
            raise ValueError(f"Unexpected archive contents: {path.name}")
        if any(not entry.isfile() for entry in entries):
            raise ValueError(f"Non-file entry in archive: {path.name}")
        return {entry.name: archive.extractfile(entry).read() for entry in entries}


def write_archive(path, contents, executables):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in sorted(contents.items()):
                info = zipfile.ZipInfo(name)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | (0o755 if name in executables else 0o644)) << 16
                archive.writestr(info, data)
        return

    with path.open("wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, data in sorted(contents.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name in executables else 0o644
                archive.addfile(info, io.BytesIO(data))


def package(tag, source, destination):
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", tag, re.ASCII):
        raise ValueError(f"Invalid release tag: {tag!r}")
    version = tag.removeprefix("v")
    engine_hashes = signed_hashes(source / "checksums.txt")
    rust_hashes = signed_hashes(source / "rust-checksums.txt")
    destination.mkdir(exist_ok=False, parents=True)
    checksums = []
    for system, machines in TARGET_MACHINES.items():
        suffix = ".exe" if system == "windows" else ""
        extension = "zip" if system == "windows" else "tar.gz"
        engine = f"1sec{suffix}"
        rust = f"1sec-engine{suffix}"
        for arch in machines:
            agent = source / f"1sec_{version}_{system}_{arch}.{extension}"
            sidecar = source / f"1sec-engine-{system}-{arch}{suffix}"
            verify_input(agent, engine_hashes)
            verify_input(sidecar, rust_hashes)
            support_files = SUPPORT_FILES | LINUX_SUPPORT_FILES if system == "linux" else SUPPORT_FILES
            contents = read_archive(agent, support_files | {engine})
            rust_binary = sidecar.read_bytes()
            if not contents[engine] or not rust_binary:
                raise ValueError(f"Missing executable content for {system}/{arch}")
            verify_executable_target(contents[engine], system, arch, f"{agent.name}:{engine}")
            verify_executable_target(rust_binary, system, arch, sidecar.name)
            del contents["install.sh"]
            contents["BUNDLE.md"] = BUNDLE_GUIDE
            contents[rust] = rust_binary
            config, changes = re.subn(RUST_ENABLED, rb"\g<1>true", contents["configs/default.yaml"])
            if changes != 1:
                raise ValueError(f"Expected one disabled Rust setting in {agent.name}")
            contents["configs/default.yaml"] = config
            bundle = destination / f"1sec-with-rust_{version}_{system}_{arch}.{extension}"
            write_archive(bundle, contents, {engine, rust})
            if read_archive(bundle, contents.keys()) != contents:
                raise ValueError(f"Could not verify bundled files: {bundle.name}")
            with bundle.open("rb") as file:
                checksums.append(f"{hashlib.file_digest(file, 'sha256').hexdigest()}  {bundle.name}\n")

    (destination / "sidecar-bundle-checksums.txt").write_text("".join(checksums), encoding="ascii", newline="\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: package-sidecar-bundles.py <tag> <verified-inputs-dir> <output-dir>")
    package(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
