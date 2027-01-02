"""1sec scan project --licenses against the licences that deps.dev names.

Usage: licenses.py go | rust | python | node | dotnet | java

The lock files are those of public projects at fixed commits. The package manager
fetches the packages, and 1-SEC reads them without a network. Then 1-SEC starts with an
empty home folder and asks the registries. deps.dev of Google is the second opinion: it
reads the packages on its own. For Rust, cargo says the licences too.

Needs: sudo, the package manager of the part, ONESEC_BIN.
"""
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from lib import BIN, check, run_row, sh

WORK = tempfile.mkdtemp(prefix="licences-")
STORES = ("GOPATH", "GOMODCACHE", "CARGO_HOME", "NUGET_PACKAGES", "GRADLE_USER_HOME", "VIRTUAL_ENV")
RUSTUP = os.environ.get("RUSTUP_HOME", os.path.expanduser("~/.rustup"))

# files, project, commit, ecosystem of 1-SEC, system of deps.dev, lowest share of clear answers here and from the registry
PARTS = {
    "go": (["go.mod", "go.sum"], "gohugoio/hugo", "792ef0f41a8217c90872b115ed8a41c213490284", "go", "go", 0.85, 0),
    "rust": ([], "BurntSushi/ripgrep", "b9cd95faf18ed6914b3b20720bb9e5ea4cffa5b9", "crates.io", "cargo", 0.95, 0.95),
    "python": (["poetry.lock"], "python-poetry/poetry", "85993df4fa7b67dbfe573cce7b2a397846b9c320", "pypi", "pypi", 0.85, 0.7),
    "node": ([], "", "", "npm", "npm", 0.9, 0.9),
    "dotnet": (["src/Api/packages.lock.json"], "bitwarden/server", "bd9de93e33b62cd8ad988e1b58f702737f97def9", "nuget", "nuget", 0.6, 0.6),
    "java": (["micrometer-core/gradle.lockfile"], "micrometer-metrics/micrometer", "fa5040b8b8c8c7a4b3834332b261e1b14b62cdbe", "maven", "maven", 0.8, 0.8),
}
# A lock file of Yarn names no licence. These are packages that many projects use.
NODE = ["express@4.21.2", "react@18.3.1", "lodash@4.17.21", "typescript@5.6.3", "webpack@5.96.1", "jest@29.7.0", "eslint@8.57.1", "sharp@0.33.5", "jszip@3.10.1", "node-forge@1.3.1"]
YARN = ("npx", "--yes", "yarn@1.22.22")


def fetch(url):
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "integration-test"}), timeout=90) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code in (404, 410):
                return None
            if attempt == 5:
                raise
        except OSError:
            if attempt == 5:
                raise
        time.sleep(3 * (attempt + 1))


def second_opinion(system, packages):
    def one(package):
        name, version = package
        text = fetch(f"https://api.deps.dev/v3/systems/{system}/packages/{urllib.parse.quote(name, safe='')}/versions/{urllib.parse.quote(version, safe='')}")
        return [] if text is None else json.loads(text).get("licenses") or []
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        return dict(zip(packages, pool.map(one, packages)))


def names(text):
    """The licences in an expression, whatever joins them. Old and new names of the GPL family count as one."""
    return {re.sub(r"-(only|or-later)$|\+$", "", w.strip()).upper() for w in re.split(r"\s+(?:AND|OR)\s+|[()/]", text) if w.strip()}


def scan(folder, home, *extra, offline=False):
    command = [BIN, "scan", "project", folder, "--json", "--licenses", "--data-dir", os.path.join(WORK, "none"), *extra]
    env = {k: v for k, v in os.environ.items() if k not in STORES} | {"HOME": home}
    if offline:
        command = ["sudo", "unshare", "-n", "env", "HOME=" + home, *command]
    done = subprocess.run(command, capture_output=True, text=True, timeout=1500, env=env)
    if done.returncode not in (0, 2, 3):
        raise RuntimeError(f"exit code {done.returncode}: {done.stderr[-500:]}")
    return done.returncode, json.loads(done.stdout)


def install(part, folder, home, packages):
    """Let the package manager fetch the packages into its own store below home."""
    env = {k: v for k, v in os.environ.items() if k not in STORES} | {"HOME": home, "RUSTUP_HOME": RUSTUP}

    def run(*args):
        sh(*args, cwd=folder, env=env, timeout=1200)
    if part == "go":
        run("go", "mod", "download")
    elif part == "rust":
        run("cargo", "fetch", "--locked")
    elif part == "node":
        run(*YARN, "install", "--ignore-scripts", "--frozen-lockfile")
    elif part == "python":
        run(sys.executable, "-m", "venv", os.path.join(folder, ".venv"))
        for name, version in packages:  # some are for Windows or macOS only
            subprocess.run([os.path.join(folder, ".venv/bin/pip"), "install", "-q", "--no-deps", "--only-binary", ":all:", f"{name}=={version}"], cwd=folder, env=env, capture_output=True, timeout=300)
    elif part == "dotnet":
        project = os.path.join(WORK, "fetch")
        os.makedirs(project)
        with open(os.path.join(project, "fetch.csproj"), "w") as f:
            f.write('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>'
                    + "".join(f'<PackageDownload Include="{n}" Version="[{v}]" />' for n, v in packages) + "</ItemGroup></Project>")
        sh("dotnet", "restore", "fetch.csproj", cwd=project, env=env, timeout=1200)
    elif part == "java":
        for name, version in packages[:60]:
            subprocess.run(["mvn", "-q", "-B", f"-Dmaven.repo.local={home}/.m2/repository",  # Java does not look at HOME
                            "dependency:get", "-Dtransitive=false", f"-Dartifact={name}:{version}:pom"], cwd=WORK, env=env, capture_output=True, timeout=300)


def compare(row, what, report, scope, truth, least, only=None):
    mine = {(p["name"], p["version"]): p for p in report["packages"] if p["scope"] == scope and p["name"] not in ("stdlib", "toolchain")}
    unclear = next((g for g in report.get("licenses") or [] if not g["license"]), {"packages": 0, "examples": []})
    known = {k: v for k, v in truth.items() if v and not any("non-standard" in x for x in v) and (only is None or k in only)}
    same, different, unknown = 0, [], []
    for key, licences in sorted(known.items()):
        told = mine[key].get("license", "")
        want = set().union(*(names(x) for x in licences))
        if names(told) == want:
            same += 1
        elif told and not re.search(r"(?i)licen[cs]e|see |,|;|^bsd$|^apache$|(?-i: or | and )", told):
            different.append(("part" if names(told) & want else "other", *key, told, mine[key].get("license_from"), licences))
        else:
            unknown.append((*key, told, licences))
    print(f"{what}: {len(mine)} packages, {len(known)} known to deps.dev, {same} the same, {len(different)} different, {len(unknown)} left; 1-SEC itself counts {unclear}", flush=True)
    for line in different:
        print(f"  different: {line}", flush=True)
    for line in unknown[:30]:
        print(f"  not clear: {line}", flush=True)
    other = [d for d in different if d[0] == "other"]
    check(row, known and not other and len(different) <= len(known) * 0.05, f"{what}: no package has another licence than deps.dev says {other[:5]}, {len(different)} name more or less")
    check(row, same >= len(known) * least, f"{what}: {same} of {len(known)} licences found, at least {least:.0%} are expected")


def trial(row, part):
    files, project, commit, scope, system, here, asked = PARTS[part]
    folder, home, empty = (os.path.join(WORK, n) for n in ("project", "home", "empty"))
    for f in (folder, home, empty):
        os.makedirs(f)
    for path in files:
        with open(os.path.join(folder, os.path.basename(path)), "wb") as f:
            f.write(fetch(f"https://raw.githubusercontent.com/{project}/{commit}/{path}"))
    if part == "rust":  # cargo needs the whole project
        sh("git", "init", "-q", folder)
        sh("git", "-C", folder, "fetch", "-q", "--depth", "1", f"https://github.com/{project}", commit)
        sh("git", "-C", folder, "checkout", "-q", "FETCH_HEAD")
    if part == "node":
        with open(os.path.join(folder, "package.json"), "w") as f:
            json.dump({"name": "trial", "version": "1.0.0", "private": True, "dependencies": dict(x.rsplit("@", 1) for x in NODE)}, f)
        sh(*YARN, "install", "--ignore-scripts", cwd=folder, timeout=900)
        sh("rm", "-rf", os.path.join(folder, "node_modules"))
    code, report = scan(folder, empty, offline=True)
    packages = sorted((p["name"], p["version"]) for p in report["packages"] if p["scope"] == scope and p["name"] not in ("stdlib", "toolchain"))
    told = [p for p in report["packages"] if p.get("license") and p["name"] != "stdlib"]
    check(row, len(packages) > 20 and not told, f"{project or part}: {len(packages)} packages, the lock file alone names {len(told)} licences, exit code {code}")
    truth = second_opinion(system, packages)

    install(part, folder, home, packages)
    code, report = scan(folder, home, offline=True)
    only = None
    if part == "java":
        only = set(packages[:60])
    if part == "python":  # those that have a file for this computer
        listed = json.loads(sh(os.path.join(folder, ".venv/bin/pip"), "list", "--format", "json").stdout)
        only = {(re.sub(r"[-_.]+", "-", p["name"]).lower(), p["version"]) for p in listed} & set(packages)
        check(row, len(only) > 20, f"pip installed {len(only)} of {len(packages)} packages")
    compare(row, "installed copies, without a network", report, scope, truth, here, only)
    if part == "rust":
        env = {k: v for k, v in os.environ.items() if k not in STORES} | {"HOME": home, "RUSTUP_HOME": RUSTUP}
        doc = json.loads(sh("cargo", "metadata", "--format-version", "1", "--locked", "--offline", cwd=folder, env=env).stdout)
        cargo = {(p["name"], p["version"]): p["license"] for p in doc["packages"] if p["source"]}
        mine = {(p["name"], p["version"]): p.get("license") for p in report["packages"]}
        wrong = [(k, v, mine.get(k)) for k, v in cargo.items() if names(v) != names(mine.get(k) or "")]
        check(row, len(cargo) > 20 and not wrong, f"cargo itself names the same licence for {len(cargo) - len(wrong)} of {len(cargo)} packages {wrong[:4]}")
    used = [g["license"] for g in report["licenses"] if g["license"] and " " not in g["license"]]
    code, strict = scan(folder, home, "--allow-licenses", ",".join(used[1:]) or "0BSD", offline=True)
    issues = strict.get("license_issues") or []
    check(row, code == 2 and used[0] in {i["license"] for i in issues}, f"without {used[0]} in the list of allowed licences: exit code {code}, {len(issues)} packages named")

    if part == "go":  # no registry names licences of Go
        return
    sh("rm", "-rf", os.path.join(folder, "node_modules"), os.path.join(folder, ".venv"))
    started = time.monotonic()
    code, report = scan(folder, empty, "--ask-registries")
    notes = [u["reason"] for u in report["unchecked"] if "the licence of" in u["reason"]]
    print(f"the registry was asked for {time.monotonic() - started:.0f} s: {notes}", flush=True)
    compare(row, "the registry", report, scope, truth, asked)
    check(row, not any("registry answered" in n or "no answer" in n or "cannot be read" in n for n in notes), f"the registry answered: {notes}")


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("licences-" + part, lambda: trial("licences-" + part, part))
