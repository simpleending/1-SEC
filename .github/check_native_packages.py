"""Native CLI smoke tests for a manually selected, independently verified archive set."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def archives(tag, system, cpu):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected a stable release tag")
    require(system in {"windows", "linux", "darwin"} and cpu in {"amd64", "arm64"}, "Unknown target")
    ext = "zip" if system == "windows" else "tar.gz"
    return [f"{name}_{tag[1:]}_{system}_{cpu}.{ext}" for name in ("1sec", "1sec-with-rust")]


def read_members(path, names):
    # Only write fixed executable and configuration names to disposable state.
    with (zipfile.ZipFile(path) if path.suffix == ".zip" else tarfile.open(path)) as archive:
        found = {}
        for entry in archive.infolist() if path.suffix == ".zip" else archive.getmembers():
            name = entry.filename if path.suffix == ".zip" else entry.name
            if name not in names:
                continue
            require(name not in found, "Duplicate package member")
            if path.suffix == ".zip":
                found[name] = archive.read(entry)
            else:
                require(entry.isfile(), "Expected a regular file")
                found[name] = archive.extractfile(entry).read()
        require(set(found) == set(names), "Missing executable or configuration")
        return found


def smoke(path, tag, sha, system, cpu, bundled):
    suffix = ".exe" if system == "windows" else ""
    agent = "1sec" + suffix
    sidecar = "1sec-engine" + suffix
    config = "configs/default.yaml"
    files = read_members(path, [agent, config] + ([sidecar] if bundled else []))
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
        for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMP", "TMPDIR", "TEMP"]:
            env[key] = temp
        for name, data in files.items():
            leaf = work / Path(name).name
            leaf.write_bytes(data)
            leaf.chmod(0o600 if name == config else 0o700)

        def run(exe, *args):
            return subprocess.check_output([str(work / exe), *args], cwd=temp, env=env,
                                           timeout=60, text=True).strip()

        banner = run(agent, "--version")
        match = re.match(r"1sec (v[0-9.]+) \(([a-f0-9]{7,40})\) ", banner)
        require(match and match[1] == tag and sha.startswith(match[2]), "Wrong Go build")
        require(banner.endswith(f" {system}/{cpu}"), "Wrong executable target")
        run(agent, "config", "--validate", "--config", "default.yaml")
        sample = json.loads(run(agent, "self-test", "--json"))
        require(sample == {"scope": "offline", "modules_started": 16, "passed": True},
                "Unexpected self-test result")
        if bundled:
            require(run(sidecar, "--version") == f"1sec-engine {tag}", "Wrong sidecar version")
        print(path.name, banner, "offline self-test and config passed", flush=True)
    return hashlib.sha256(files[agent]).digest()


def main():
    mode, = sys.argv[1:]
    require(mode in {"download", "verify"}, "Expected download or verify")
    tag, sha = os.environ["RELEASE_TAG"], os.environ["GITHUB_SHA"]
    system, cpu = os.environ["TARGET_OS"], os.environ["TARGET_CPU"]
    require(re.fullmatch("[a-f0-9]{40}", sha), "Expected a source commit")
    require(platform.system().lower() == system, "Wrong host OS")
    arch = os.environ["RUNNER_ARCH"].lower()
    require({"x64": "amd64", "arm64": "arm64"}.get(arch) == cpu, "Wrong runner architecture")
    assets = json.loads(os.environ["RELEASE_ASSETS"])
    repo = os.environ["GITHUB_REPOSITORY"]
    folder = Path(os.environ["RUNNER_TEMP"]) / "signed-packages"
    folder.mkdir(exist_ok=True)
    binaries = []
    for i, name in enumerate(archives(tag, system, cpu)):
        record = assets[name]
        asset_id, digest = record["id"], record["digest"]
        require(type(asset_id) is int and asset_id > 0, "Invalid asset ID")
        require(re.fullmatch("sha256:[a-f0-9]{64}", digest), "Invalid archive digest")
        path = folder / name
        if mode == "download":
            with path.open("xb") as out:
                subprocess.run(["gh", "api", f"repos/{repo}/releases/assets/{asset_id}",
                                "-H", "Accept: application/octet-stream"], stdout=out, timeout=180, check=True)
        require("sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() == digest, "Archive mismatch")
        if mode == "verify":
            binaries.append(smoke(path, tag, sha, system, cpu, i == 1))
    if mode == "verify":
        require(binaries[0] == binaries[1], "Standalone and bundled agent differ")


if __name__ == "__main__":
    main()
