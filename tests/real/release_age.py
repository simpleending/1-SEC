"""1sec scan project --min-age-days against npm, PyPI and RubyGems themselves.

Usage: release_age.py npm | pypi | gems | small

The lock files are those of public projects at fixed commits. When each release came
out is asked here a second time, at other addresses of the registries than 1-SEC uses.
small uses files made here: releases of the last days, packages that nobody has, a
registry of your own, and no network.

Needs: sudo, ONESEC_BIN.
"""
import concurrent.futures
import datetime
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from lib import BIN, check, run_row

WORK = tempfile.mkdtemp(prefix="age-")
NOW = datetime.datetime.now(datetime.UTC)
DAY = datetime.timedelta(days=1)


def fetch(url, accept="application/json"):
    for attempt in range(7):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "integration-test"}), timeout=90) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code in (404, 410):
                return None
            if attempt == 6:
                raise
        except OSError:
            if attempt == 6:
                raise
        time.sleep(4 * (attempt + 1))


def when(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def npm_times(name):
    doc = fetch("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
    return {} if doc is None else {v: when(t) for v, t in doc["time"].items() if v in doc.get("versions", {})}


def pypi_times(name):
    """The last file of each release, from the index that pip reads."""
    doc, out = fetch(f"https://pypi.org/simple/{name}/", "application/vnd.pypi.simple.v1+json"), {}
    for f in (doc or {"files": []})["files"]:
        file = f["filename"]
        version = file.split("-")[1] if file.endswith(".whl") else re.sub(r"(\.tar\.gz|\.zip|\.tar\.bz2|\.tgz)$", "", file).rsplit("-", 1)[-1]
        at = when(f["upload-time"])
        out[version] = max(at, out.get(version, at))
    return out


def gem_times(name):
    out = {}
    for v in fetch(f"https://rubygems.org/api/v1/versions/{name}.json") or []:
        out.setdefault(v["number"], []).append(when(v["created_at"]))
    return out


TIMES = {"npm": npm_times, "pypi": pypi_times, "rubygems": gem_times}


def scan(folder, days, *extra, before=()):
    started = time.monotonic()
    done = subprocess.run([*before, BIN, "scan", "project", folder, "--json", "--min-age-days", str(days), "--data-dir", os.path.join(WORK, "none"), *extra], capture_output=True, text=True, timeout=1500)
    if done.returncode not in (0, 2, 3):
        raise RuntimeError(f"exit code {done.returncode}: {done.stderr[-500:]}")
    report = json.loads(done.stdout)
    return done.returncode, report, [u["reason"] for u in report["unchecked"] if "the age of" in u["reason"]], time.monotonic() - started


def put(name, text):
    folder = tempfile.mkdtemp(dir=WORK)
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write(text if isinstance(text, str) else json.dumps(text, indent=1))
    return folder


LOCKS = {
    "npm": ("npm", "tooljet/tooljet", "10eacedcb587f37469f0a92f83459b0be0c1d537", "package-lock.json"),
    "pypi": ("pypi", "immich-app/immich", "9fb8ce76f51f86d7d84e876dc7628e8fc3f00278", "machine-learning/uv.lock"),
    "gems": ("rubygems", "mastodon/mastodon", "aa681189f3ef03f319cdb8674c3bdb623f6da4f1", "Gemfile.lock"),
}


def lock(row, part):
    scope, project, commit, path = LOCKS[part]
    with urllib.request.urlopen(f"https://raw.githubusercontent.com/{project}/{commit}/{path}", timeout=90) as response:
        folder = put(os.path.basename(path), response.read().decode())
    code, report, notes, took = scan(folder, 1)
    packages = sorted({(p["name"], p["version"]) for p in report["packages"] if p["scope"] == scope and not p.get("registry")})
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        names = sorted({n for n, _ in packages})
        times = dict(zip(names, pool.map(TIMES[scope], names)))
    truth, missing = {}, []
    for name, version in packages:
        at = times[name].get(version)
        if at is None and scope == "pypi":
            at = times[name].get(re.sub(r"\+.*", "", version))
        if at is None:
            missing.append(f"{name} {version}")
        else:
            truth[(name, version)] = at if isinstance(at, list) else [at]
    print(f"{project}: {len(packages)} releases, {len(missing)} unknown to the registry: {missing[:8]}; first scan {took:.0f} s, notes {notes}", flush=True)
    for days in (30, 365):
        code, report, notes, took = scan(folder, days)
        young = {(y["package"], y["version"]): when(y["published_at"]) for y in report.get("young_releases") or []}
        limit = NOW - days * DAY
        hour = datetime.timedelta(hours=1)
        want = {k for k, at in truth.items() if max(at) > limit + hour}
        perhaps = {k for k, at in truth.items() if max(at) > limit - hour and min(at) < limit + hour}
        wrong = sorted((want - perhaps) - set(young)) + sorted(set(young) - want - perhaps)
        other = [f"{k}: {at} or {truth[k]}" for k, at in young.items() if k in truth and min(abs(at - t) for t in truth[k]) > datetime.timedelta(seconds=2)]
        count = re.findall(r"the age of (\d+) releases is not known, because the public registry does not have them", " ".join(notes))
        check(row, len(truth) > 50 and not wrong and not other, f"{project} {days} days: {len(young)} of {len(truth)} releases are younger, the registry says {len(want)}; different {wrong[:6]}; other times {other[:3]} ({took:.0f} s)")
        check(row, sum(map(int, count)) == len(missing) and not any("(the registry" in n or "no answer" in n for n in notes), f"{project} {days} days: {len(missing)} are not in the registry; 1-SEC: {notes}")
        check(row, (code == 2) == bool(young), f"{project} {days} days: exit code {code} with {len(young)} young releases")


def npm_lock(packages):
    return {"name": "trial", "lockfileVersion": 3, "packages": {"": {"name": "trial"}, **{"node_modules/" + n: {"version": v, "resolved": r} for n, v, r in packages}}}


def small(row, _):
    fresh = "onesec-ci-" + secrets.token_hex(8)
    newest = lambda times: max(((max(at) if isinstance(at, list) else at), v) for v, at in times.items())
    found = {"npm": {n: newest(npm_times(n)) for n in ("caniuse-lite", "@aws-sdk/client-s3", "is-odd")}, "pypi": {n: newest(pypi_times(n)) for n in ("boto3", "six")},
             "rubygems": {n: newest(gem_times(n)) for n in ("aws-partitions", "rainbow")}}
    print({k: {n: (v, str(at)) for n, (at, v) in x.items()} for k, x in found.items()}, flush=True)
    folder = put("package-lock.json", npm_lock([(n, v, f"https://registry.npmjs.org/{n}/-/{n.split('/')[-1]}-{v}.tgz") for n, (_, v) in found["npm"].items()]
                                               + [(fresh, "1.0.0", f"https://registry.npmjs.org/{fresh}/-/{fresh}-1.0.0.tgz"), ("is-even", "99.0.0", "https://registry.npmjs.org/is-even/-/is-even-99.0.0.tgz"),
                                                  ("inner-tool", "1.0.0", "https://packages.example.test/inner-tool/-/inner-tool-1.0.0.tgz")]))
    with open(os.path.join(folder, "requirements.txt"), "w") as f:
        f.write("".join(f"{n}=={v}\n" for n, (_, v) in found["pypi"].items()) + f"{fresh}==1.0.0\n")
    with open(os.path.join(folder, "Gemfile.lock"), "w") as f:
        f.write("GEM\n  remote: https://rubygems.org/\n  specs:\n" + "".join(f"    {n} ({v})\n" for n, (_, v) in found["rubygems"].items()) + f"    {fresh} (1.0.0)\n\nPLATFORMS\n  ruby\n")
    code, report, notes, _ = scan(folder, 30)
    young = {(y["ecosystem"], y["package"]) for y in report.get("young_releases") or []}
    want = {(scope, n) for scope, x in found.items() for n, (at, _) in x.items() if at > NOW - 30 * DAY}
    check(row, len({s for s, _ in want}) == 3 and young == want and code == 2, f"the newest releases of today: {sorted(young)}, expected {sorted(want)}, exit code {code}")
    text = " ".join(notes)
    check(row, "the age of 4 releases" in text and text.count(fresh) == 3 and "is-even 99.0.0" in text and "the age of 1 releases is not known, because they come from a registry of your own" in text, f"packages that nobody has, and one of another registry: {notes}")
    code, report, _, _ = scan(folder, 30, "--fail-on", "never")
    check(row, code in (0, 3) and report.get("young_releases"), f"with --fail-on never: exit code {code}, {len(report.get('young_releases') or [])} listed")
    code, report, notes, took = scan(folder, 30, before=("sudo", "unshare", "-n"))
    check(row, code == 3 and not report.get("young_releases") and "the registry gave no answer" in " ".join(notes) and took < 60, f"without a network: exit code {code} after {took:.0f} s, {notes}")
    code, report, notes, _ = scan(put("package-lock.json", npm_lock([("is-odd", "3.0.1", "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz")])), 30, "--allow-unchecked")
    check(row, code == 0 and not report.get("young_releases") and not notes, f"an old release alone is quiet: exit code {code}, {notes}")


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("age-" + part, lambda: (small if part == "small" else lock)("age-" + part, part))
