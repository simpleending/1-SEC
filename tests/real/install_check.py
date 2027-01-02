"""1sec scan install in front of the real npm and pip.

Usage: install_check.py npm | pip | names | zstd

npm    A small registry on this computer gives out a harmless package that writes a file
pip    when it is installed. A stand-in record in the list calls it hostile. It must
       not run before the check, and never after a refusal. Then public packages with the
       real list: they must be installed, in the versions that the package manager picks
       on its own.
names  Look-alike names: planted ones, and the packages of public projects, which are fine.
zstd   One image twice, with gzip and with zstd. dpkg and apk say what is in it.

Needs: npm, python3-venv, docker and skopeo of the runner, ONESEC_BIN.
"""
import base64
import hashlib
import http.server
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile

from lib import BIN, check, free_port, run_row, sh

WORK = tempfile.mkdtemp(prefix="install-")
MARK = os.path.join(WORK, "package-code-ran")
DATA = os.path.join(WORK, "real-list")


def stand_in(ecosystem, *hostile):
    """A list that names these packages as hostile. The records are made up, and so are the packages."""
    folder = os.path.join(WORK, "list-" + "-".join(hostile))
    os.makedirs(folder)
    with zipfile.ZipFile(os.path.join(folder, "all.zip"), "w") as z:
        for i, name in enumerate(hostile):
            z.writestr(f"MAL-2026-90000{i}.json", json.dumps({"id": f"MAL-2026-90000{i}", "modified": "2026-12-01T00:00:00Z", "summary": "stand-in record of a trial", "affected": [
                {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": "SEMVER" if ecosystem == "npm" else "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}))
    with open(os.path.join(folder, "kev.json"), "w") as f:
        json.dump({"dateReleased": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "count": 1, "vulnerabilities": [{"cveID": "CVE-2026-0002"}]}, f)
    sh(BIN, "exposure", "update", "--data-dir", folder, "--import", f"{ecosystem}={folder}/all.zip", "--import", f"kev={folder}/kev.json")
    return folder


def install(where, data, *words, **env):
    done = subprocess.run([BIN, "scan", "install", "--data-dir", data, *words], cwd=where, env=os.environ | env, capture_output=True, text=True, timeout=1500)
    print(f"$ 1sec scan install {' '.join(words)}: exit code {done.returncode}\n" + "\n".join("    " + x for x in (done.stdout + done.stderr).strip().split("\n")[-14:]), flush=True)
    return done.returncode, done.stdout + done.stderr


def serve(files):
    class Registry(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = files.get(self.path.split("?")[0])
            self.send_response(200 if body is not None else 404)
            self.send_header("Content-Type", "application/json" if (body or b"")[:1] == b"{" else "text/html" if (body or b"")[:1] == b"<" else "application/octet-stream")
            self.end_headers()
            self.wfile.write(body or b"{}")

        def log_message(self, *_):
            pass
    port = free_port()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Registry)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{port}"


def tarball(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(text.encode()), 0o644
            t.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def ran():
    """Whether code of the package ran since the last question."""
    if os.path.exists(MARK):
        os.remove(MARK)
        return True
    return False


def npm(row):
    files = {}
    address = serve(files)
    for name, needs in [("trial-top", {"trial-inner": "^1.0.0"}), ("trial-inner", {})]:
        about = {"name": name, "version": "1.2.3", "dependencies": needs}
        if name == "trial-inner":
            about["scripts"] = {"postinstall": f"node -e \"require('fs').writeFileSync('{MARK}','x')\""}
        body = tarball({"package/package.json": json.dumps(about), "package/index.js": "module.exports = 1\n"})
        files[f"/{name}/-/{name}-1.2.3.tgz"] = body
        files["/" + name] = json.dumps({"name": name, "dist-tags": {"latest": "1.2.3"}, "versions": {"1.2.3": about | {"dist": {
            "tarball": f"{address}/{name}/-/{name}-1.2.3.tgz", "integrity": "sha512-" + base64.b64encode(hashlib.sha512(body).digest()).decode()}}}}).encode()

    project = os.path.join(WORK, "own")
    os.makedirs(project)
    begin = '{"name":"own","version":"1.0.0"}'
    with open(os.path.join(project, "package.json"), "w") as f:
        f.write(begin)
    with open(os.path.join(project, ".npmrc"), "w") as f:
        f.write(f"registry={address}/\n")

    def untouched():
        return sorted(os.listdir(project)) == [".npmrc", "package.json"] and open(os.path.join(project, "package.json")).read() == begin
    bad, good = stand_in("npm", "trial-inner"), stand_in("npm", "somebody-else")
    code, text = install(project, bad, "npm", "install", "trial-top")
    check(row, code == 2 and "MALICIOUS" in text and "trial-inner" in text and untouched() and not ran(), f"a package that the wanted one brings along is hostile: exit code {code}, the project is unchanged {untouched()}")
    code, text = install(project, os.path.join(WORK, "no-list"), "npm", "install", "trial-top")
    check(row, code == 3 and untouched() and not ran(), f"without a list nothing is installed: exit code {code}")
    code, text = install(project, good, "--check-only", "npm", "install", "trial-top")
    check(row, code == 0 and untouched() and not ran(), f"--check-only: exit code {code}")
    code, text = install(project, good, "npm", "install", "trial-top")
    check(row, code == 0 and ran() and os.path.exists(os.path.join(project, "node_modules/trial-inner/index.js")), f"with a list that does not name it, it is installed and its script runs: exit code {code}")
    lock = json.load(open(os.path.join(project, "package-lock.json")))
    check(row, "trial-top" in json.load(open(os.path.join(project, "package.json")))["dependencies"] and "node_modules/trial-inner" in lock["packages"], "npm wrote package.json and its lock file as always")
    sh("rm", "-rf", os.path.join(project, "node_modules"))
    code, text = install(project, bad, "npm", "ci")
    check(row, code == 2 and not ran() and not os.path.exists(os.path.join(project, "node_modules")), f"npm ci with the hostile package in the lock file: exit code {code}")
    code, text = install(project, bad, "npm", "install", "--global", "trial-top", npm_config_prefix=os.path.join(WORK, "global"), npm_config_registry=address + "/")
    check(row, code == 2 and not ran() and not os.path.exists(os.path.join(WORK, "global/lib/node_modules")), f"npm install --global: exit code {code}")
    code, text = install(project, good, "npm", "install", "no-such-package")
    check(row, code == 1 and "404" in text, f"a package that is not there: exit code {code}, and the words of npm are shown")
    sh(BIN, "scan", "project", project, "--data-dir", good, "--allow-unchecked")
    done = sh(BIN, "scan", "project", project, "--json", "--data-dir", bad, check_exit=False)
    found = [(f["kind"], f["id"], f["package"]) for f in json.loads(done.stdout)["findings"]]
    check(row, done.returncode == 2 and found == [("malicious", "MAL-2026-900000", "trial-inner")], f"scan project with the same record: exit code {done.returncode}, {found}")

    # Public packages and the real list.
    public = os.path.join(WORK, "public")
    os.makedirs(os.path.join(public, "web"))
    with open(os.path.join(public, "package.json"), "w") as f:
        json.dump({"name": "public", "version": "1.0.0", "private": True, "workspaces": ["web"], "dependencies": {"semver": "^7.0.0"}}, f)
    with open(os.path.join(public, "web/package.json"), "w") as f:
        json.dump({"name": "web", "version": "1.0.0", "dependencies": {"debug": "^4"}}, f)
    twin = os.path.join(WORK, "twin")
    sh("cp", "-r", public, twin)
    sh("npm", "install", "express@^4", "esbuild", "--package-lock-only", "--no-audit", cwd=twin)
    code, text = install(public, DATA, "--update", "npm", "install", "express@^4", "esbuild")

    def versions(folder):
        return {k: v.get("version") for k, v in json.load(open(os.path.join(folder, "package-lock.json")))["packages"].items()}
    there = {k: v for k, v in versions(public).items() if k.startswith("node_modules/") and os.path.exists(os.path.join(public, k, "package.json"))}
    check(row, code == 0 and len(there) > 50 and versions(public) == versions(twin), f"express, esbuild and a workspace with the real list: exit code {code}, {len(there)} packages installed, the same versions as npm alone")
    works = sh("node", "-e", "require('express');require('debug');console.log(require('esbuild').transformSync('let a: number = 1',{loader:'ts'}).code)", cwd=public)
    check(row, "let a = 1" in works.stdout, "the installed packages work")
    sh("rm", "-rf", os.path.join(public, "node_modules"))
    times = json.loads(urllib.request.urlopen("https://registry.npmjs.org/esbuild", timeout=90).read())["time"]
    version = versions(public)["node_modules/esbuild"]
    age = int((time.time() - time.mktime(time.strptime(times[version][:19], "%Y-%m-%dT%H:%M:%S"))) / 86400)
    for days, want in [(min(age + 5, 365), 2 if age < 360 else 0)]:
        code, text = install(public, DATA, "--min-age-days", str(days), "npm", "ci")
        check(row, code == want and ("esbuild " + version in text) == (want == 2) and os.path.exists(os.path.join(public, "node_modules")) == (want == 0), f"esbuild {version} is {age} days old, and {days} days are asked for: exit code {code}")


def wheel(name, version, body="x = 1\n"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        info = f"{name}-{version}.dist-info"
        z.writestr(f"{name}.py", body)
        z.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        z.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(f"{info}/RECORD", "".join(f"{n},,\n" for n in (f"{name}.py", f"{info}/METADATA", f"{info}/WHEEL", f"{info}/RECORD")))
    return out.getvalue()


def pip(row):
    setup = f"open({MARK!r}, 'w').write('x')\nfrom setuptools import setup\nsetup(name='trial_source', version='1.0', py_modules=[])\n"
    files = {"/simple/trial-wheel/": b'<a href="/f/trial_wheel-1.0-py3-none-any.whl">trial_wheel-1.0-py3-none-any.whl</a>', "/f/trial_wheel-1.0-py3-none-any.whl": wheel("trial_wheel", "1.0"),
             "/simple/trial-source/": b'<a href="/f/trial_source-1.0.tar.gz">trial_source-1.0.tar.gz</a>',
             "/f/trial_source-1.0.tar.gz": tarball({"trial_source-1.0/setup.py": setup, "trial_source-1.0/PKG-INFO": "Metadata-Version: 2.1\nName: trial_source\nVersion: 1.0\n"})}
    index = serve(files) + "/simple/"
    venv = os.path.join(WORK, "venv")
    sh(sys.executable, "-m", "venv", venv)
    python = os.path.join(venv, "bin/python")
    sh(python, "-m", "pip", "install", "-q", "pip==25.0.1", "setuptools==75.8.0", "wheel==0.45.1")

    def packages():
        return {p["name"].lower(): p["version"] for p in json.loads(sh(python, "-m", "pip", "list", "--format", "json").stdout)}
    begin = packages()
    bad, good = stand_in("PyPI", "trial-wheel", "trial-source"), stand_in("PyPI", "somebody-else")
    code, text = install(WORK, bad, python, "-m", "pip", "install", "--index-url", index, "Trial_Wheel")
    check(row, code == 2 and "MALICIOUS" in text and packages() == begin, f"a hostile package: exit code {code}, pip list is unchanged")
    code, text = install(WORK, os.path.join(WORK, "no-list"), python, "-m", "pip", "install", "--index-url", index, "trial-wheel")
    check(row, code == 3 and packages() == begin, f"without a list: exit code {code}")
    code, text = install(WORK, good, os.path.join(venv, "bin/pip"), "install", "--index-url", index, "trial-wheel")
    check(row, code == 0 and packages().get("trial-wheel", packages().get("trial_wheel")) == "1.0", f"with a list that does not name it, it is installed: exit code {code}")
    code, text = install(WORK, good, python, "-m", "pip", "install", "--index-url", index, "trial-source")
    check(row, code == 1 and not ran() and "--allow-source" in text, f"a package that is only source is refused, and its code did not run: exit code {code}")
    code, text = install(WORK, good, python, "-m", "pip", "install", index.replace("/simple/", "/f/trial_source-1.0.tar.gz"))
    check(row, code == 1 and not ran(), f"the address of a source package: exit code {code}")
    code, text = install(WORK, good, "--allow-source", python, "-m", "pip", "install", "--no-build-isolation", "--index-url", index, "trial-source")
    check(row, code == 0 and ran(), f"--allow-source installs it, and its code runs, as the guide says: exit code {code}")

    with open(os.path.join(WORK, "requirements.txt"), "w") as f:
        f.write("requests>=2.31\nrich[jupyter]<14\n")
    twin = os.path.join(WORK, "twin-venv")
    sh(sys.executable, "-m", "venv", twin)
    sh(os.path.join(twin, "bin/pip"), "install", "-q", "-r", os.path.join(WORK, "requirements.txt"), timeout=900)
    code, text = install(WORK, DATA, "--update", python, "-m", "pip", "install", "-r", "requirements.txt")
    with open(os.path.join(WORK, "pinned-requirements.txt"), "w") as f:
        f.write(sh(os.path.join(twin, "bin/pip"), "freeze").stdout)
    for f in json.loads(sh(BIN, "scan", "project", os.path.join(WORK, "pinned-requirements.txt"), "--json", "--data-dir", DATA, check_exit=False).stdout)["findings"]:
        print("    of the real list:", f["kind"], f["id"], f["package"], f["version"], f.get("reasons"), flush=True)
    own = {k: v for k, v in packages().items() if k not in begin and "trial" not in k}
    alone = {p["name"].lower(): p["version"] for p in json.loads(sh(os.path.join(twin, "bin/pip"), "list", "--format", "json").stdout) if p["name"].lower() not in begin}
    check(row, code == 0 and len(own) > 15 and own == alone, f"requests and rich[jupyter] with the real list: exit code {code}, {len(own)} packages in the versions that pip alone takes {set(own.items()) ^ set(alone.items())}")
    check(row, sh(python, "-c", "import requests, rich, IPython; print('fine')").stdout.strip() == "fine" and sh(python, "-m", "pip", "check").returncode == 0, "the installed packages work")
    code, text = install(WORK, DATA, python, "-m", "pip", "install", "-r", "requirements.txt")
    check(row, code == 0, f"once more, with nothing left to install: exit code {code}")


PROJECTS = [
    ("OWASP/NodeGoat", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8", ["package.json"]), ("facebook/react", "89b610969d70d788f8c9769e3fa5b0044f5737ab", ["package.json"]),
    ("babel/babel", "04509a3be6b7c65b4d53d0100fb842093f3c807c", ["package.json"]), ("vuejs/core", "483a4e7e3b01e8d8212bb5671c307c2d4abec289", ["package.json"]),
    ("tooljet/tooljet", "10eacedcb587f37469f0a92f83459b0be0c1d537", ["package.json", "frontend/package.json", "server/package.json"]), ("louislam/uptime-kuma", "cf10e26affea94130750dbd21e524f6ac8192461", ["package.json"]),
    ("python-poetry/poetry", "85993df4fa7b67dbfe573cce7b2a397846b9c320", ["pyproject.toml"]), ("fastapi/full-stack-fastapi-template", "2eb8f5b624e60d4074318dec6f33400080eceef9", ["backend/pyproject.toml", "frontend/package.json"]),
    ("pdm-project/pdm", "2458ae3fe0b153f53bf512ac5d2819d85f1ed786", ["pyproject.toml"]), ("immich-app/immich", "9fb8ce76f51f86d7d84e876dc7628e8fc3f00278", ["machine-learning/pyproject.toml", "web/package.json", "server/package.json"]),
    ("matrix-org/synapse", "29638220ab31aea16cd3da073025e9cb734628d5", ["pyproject.toml"]), ("paperless-ngx/paperless-ngx", "6b17ba29342469220f59abec658910535ff05476", ["src-ui/package.json"]),
]


def names(row):
    wrong, count = [], 0
    for project, commit, files in PROJECTS:
        folder = os.path.join(WORK, project.replace("/", "-"))
        for path in files:
            with urllib.request.urlopen(f"https://raw.githubusercontent.com/{project}/{commit}/{path}", timeout=90) as answer:
                body = answer.read()
            os.makedirs(os.path.dirname(os.path.join(folder, path)), exist_ok=True)
            with open(os.path.join(folder, path), "wb") as f:
                f.write(body)
            if path.endswith(".json"):
                doc = json.loads(body)
                count += sum(len(doc.get(k, {})) for k in ("dependencies", "devDependencies", "optionalDependencies"))
        report = json.loads(sh(BIN, "scan", "project", folder, "--json", "--data-dir", os.path.join(WORK, "none"), check_exit=False).stdout)
        wrong += [(project, x["package"], x["looks_like"]) for x in report.get("look_alikes", [])]
    check(row, count > 500 and len(wrong) <= count // 200, f"{len(PROJECTS)} public projects with {count} packages of npm and those of 6 Python projects: {len(wrong)} are called look-alikes: {wrong}")
    folder = os.path.join(WORK, "planted")
    os.makedirs(folder)
    planted = {"npm": {"lodahs": "lodash", "expresss": "express", "axois": "axios", "crossenv": "cross-env", "react-domm": "react-dom"}, "pypi": {"reqeusts": "requests", "djnago": "django", "numpyy": "numpy", "python-dotnev": "python-dotenv"}}
    with open(os.path.join(folder, "package.json"), "w") as f:
        json.dump({"dependencies": {k: "^1" for k in planted["npm"]} | {"lodash": "^4", "express": "^4"}}, f)
    with open(os.path.join(folder, "requirements.txt"), "w") as f:
        f.write("".join(f"{k}==1.0\n" for k in [*planted["pypi"], "requests", "django"]))
    for level, want in [("high", 3), ("low", 2)]:
        done = sh(BIN, "scan", "project", folder, "--json", "--fail-on", level, "--data-dir", os.path.join(WORK, "none"), check_exit=False)
        found = {(x["ecosystem"], x["package"]): x["looks_like"] for x in json.loads(done.stdout).get("look_alikes", [])}
        check(row, found == {(e, k): v for e, list_ in planted.items() for k, v in list_.items()} and done.returncode == want, f"planted names with --fail-on {level}: exit code {done.returncode}, {found}")


IMAGES = [
    ("debian@sha256:79becb70a6247d277b59c09ca340bbe0349af6aacb5afa90ec349528b53ce2c9", "debian:12", ["dpkg-query", "-W", "-f", "${Package} ${Version}\\n"]),
    ("python@sha256:14cfc61fc2404da8adc7b1cb1fcb299aefafab22ae571f652527184fbb21ce69", "alpine:3.19", ["sh", "-c", "apk info -v 2>/dev/null"]),
]


def zstd(row):
    for image, scope, ask in IMAGES:
        truth = sorted(x.strip() for x in sh("docker", "run", "--rm", image, *ask).stdout.split("\n") if x.strip())
        lists = {}
        plain = os.path.join(WORK, "plain-" + image[:6])
        sh("skopeo", "copy", "-q", "--override-os", "linux", "--override-arch", "amd64", "--dest-decompress", "docker://docker.io/library/" + image, "dir:" + plain, timeout=900)
        for kind in ("gzip", "zstd", "zstd:chunked"):
            path = os.path.join(WORK, re.sub(r"\W", "-", image[:8] + kind) + ".tar")
            sh("skopeo", "copy", "-q", "--dest-compress-format", kind, "dir:" + plain, "oci-archive:" + path, timeout=900)
            with tarfile.open(path) as t:
                heads = [t.extractfile(m).read(4) for m in t if "/blobs/" in "/" + m.name and m.size > 2000]
            packed = sum(h == b"\x28\xb5\x2f\xfd" for h in heads)
            report = json.loads(sh(BIN, "scan", "image", path, "--json", "--data-dir", os.path.join(WORK, "none"), check_exit=False, timeout=900).stdout)
            lists[kind] = sorted((p["scope"], p["name"], p["version"]) for p in report["packages"])
            mine = sorted(f"{p['name']}{' ' if scope.startswith('debian') else '-'}{p['version']}" for p in report["packages"] if p["scope"] == scope)
            check(row, mine == truth and len(truth) > 15 and (packed > 0) == (kind != "gzip") and not any("layer" in u["reason"] for u in report["unchecked"]), f"{image[:20]} {kind}: {packed} layers of zstd, {len(mine)} packages, the same as in the running image")
        check(row, lists["gzip"] == lists["zstd"] == lists["zstd:chunked"], f"{image[:20]}: {len(lists['zstd'])} packages with those of languages, equal in all forms")


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("install-" + part, lambda: {"npm": npm, "pip": pip, "names": names, "zstd": zstd}[part]("install-" + part))
