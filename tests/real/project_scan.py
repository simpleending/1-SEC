"""1sec scan project, secrets and image against real lock files, repositories and images.

projects  Lock files of public projects at fixed commits. The packages must be
          those that the file names, read here a second way, and the findings
          must agree with what OSV's own database says about each version.
packages  Only the first half of projects: no advisory data is fetched.
secrets   Keys made for this run, in files and in the Git history.
images    Official images written by docker save. The packages must be those
          that the package manager of the image lists.

The log is public. It says where 1-SEC and the facts differ, and nothing about
other tools. Needs: git, go, docker, openssl, python3-jsonschema,
ONESEC_BIN.
"""
import base64
import binascii
import datetime
import json
import os
import re
import secrets as randomness
import shutil
import string
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.request

from lib import BIN, check, run_row, sh

WORK = tempfile.mkdtemp(prefix="scan-")
DATA = os.path.join(WORK, "data")
RECENT = datetime.timedelta(days=3)
SCHEMAS = os.environ.get("SBOM_SCHEMAS", "")


def scan(*args, **kwargs):
    """Run 1sec scan and return its exit code, output and notes."""
    done = subprocess.run([BIN, "scan", *args], capture_output=True, text=True, encoding="utf-8", timeout=1800, **kwargs)
    return done.returncode, done.stdout, done.stderr


def fetch(url, body=None):
    request = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None,
                                     {"Content-Type": "application/json", "User-Agent": "integration-test"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == 3 or isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise


# --- the packages that a file names, read a second way ---

def from_npm(text):
    doc, out = json.loads(text), set()
    for place, p in doc.get("packages", {}).items():
        if "node_modules/" in place and not p.get("link") and "version" in p and re.match(r"$|https://registry\.(npmjs|yarnpkg)\.", p.get("resolved", "")):
            out.add((p.get("name") or place.rsplit("node_modules/", 1)[1], p["version"]))

    def walk(deps):
        for name, d in deps.items():
            version = d["version"]
            if version.startswith("npm:"):
                name, version = version[4:].rsplit("@", 1)
            if re.match(r"\d", version):
                out.add((name, version))
            walk(d.get("dependencies", {}))
    if "packages" not in doc:
        walk(doc.get("dependencies", {}))
    return out


def from_yarn(text):
    out = set()
    for block in re.split(r"\n\n+", text):
        version = re.search(r'^  version:? "?([^"\n]+)"?$', block, re.M)
        again = re.search(r'^  resolution: "(@?[^@"]+)@npm:([^":]+)', block, re.M)  # since version 2
        first = re.match(r'(?:#.*\n|\n)*"?(@?[^@"\s]+)@(?:npm:(@?[^@"\s]+)@)?', block)
        if again:
            out.add(again.groups())
        elif version and first and "  resolution:" not in block:
            out.add((first[2] or first[1], version[1]))
    return out


def from_pnpm(text):
    out = set()
    for key in re.findall(r"^  '?(/?[^\s']+)'?:$", text.split("\npackages:\n", 1)[1], re.M):
        m = re.match(r"/?(@?[^@/]+(?:/[^@/]+)?)[@/](\d[^(_]*)", key)
        if m:
            out.add(m.groups())
    return out


def from_toml(text):
    out = set()
    for p in tomllib.loads(text)["package"]:
        source = p.get("source", {})
        if isinstance(source, dict) and set(source) & {"editable", "virtual", "git", "directory", "path"} or source.__class__ is dict and source.get("type") in ("git", "directory", "file", "url"):
            continue
        if isinstance(source, str) and not source.startswith("registry"):
            continue
        out.add((p["name"], p["version"]))
    return out


def from_cargo(text):
    return {(p["name"], p["version"]) for p in tomllib.loads(text)["package"] if p.get("source", "").startswith("registry")}


def from_pipfile(text):
    doc = json.loads(text)
    return {(name, p["version"].removeprefix("==")) for part in ("default", "develop") for name, p in doc[part].items() if "version" in p}


def from_composer(text):
    doc = json.loads(text)
    return {(p["name"], p["version"]) for part in ("packages", "packages-dev") for p in doc[part]}


def from_gemfile(text):
    gems = text.split("GEM\n", 1)[1].split("\n\n", 1)[0]
    # A file built for one processor has its name behind the version.
    return {(n, re.sub(r"-(x86|x64|arm|aarch|java|universal).*", "", v)) for n, v in re.findall(r"^    ([^ ]+) \(([^)]+)\)$", gems, re.M)}


def from_gradle(text):
    return {(f"{g}:{n}", v) for g, n, v in re.findall(r"^([^:#\s]+):([^:\s]+):([^=\s]+)=", text, re.M)}


def from_nuget(text):
    return {(name, p["resolved"]) for group in json.loads(text)["dependencies"].values() for name, p in group.items() if "resolved" in p}


def from_gomod(text):
    path = os.path.join(tempfile.mkdtemp(dir=WORK), "go.mod")
    with open(path, "w") as f:
        f.write(text)
    doc = json.loads(sh("go", "mod", "edit", "-json", path).stdout)
    swap = {r["Old"]["Path"]: r["New"] for r in doc.get("Replace") or []}
    used = [swap.get(r["Path"], r) for r in doc["Require"]]
    return {(r["Path"], r["Version"]) for r in used if "Version" in r}


# file, project, commit, ecosystem of OSV, second reader
FILES = [
    ("package-lock.json", "OWASP/NodeGoat", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8", "npm", from_npm),
    ("yarn.lock", "facebook/react", "89b610969d70d788f8c9769e3fa5b0044f5737ab", "npm", from_yarn),
    ("yarn.lock", "babel/babel", "04509a3be6b7c65b4d53d0100fb842093f3c807c", "npm", from_yarn),
    ("pnpm-lock.yaml", "vuejs/core", "483a4e7e3b01e8d8212bb5671c307c2d4abec289", "npm", from_pnpm),
    ("poetry.lock", "python-poetry/poetry", "85993df4fa7b67dbfe573cce7b2a397846b9c320", "PyPI", from_toml),
    ("backend/uv.lock", "fastapi/full-stack-fastapi-template", "2eb8f5b624e60d4074318dec6f33400080eceef9", "PyPI", from_toml),
    ("pdm.lock", "pdm-project/pdm", "2458ae3fe0b153f53bf512ac5d2819d85f1ed786", "PyPI", from_toml),
    ("Pipfile.lock", "pypa/pipenv", "d378b9f91c811c95069cda9369465aae11bf67a4", "PyPI", from_pipfile),
    ("go.mod", "gohugoio/hugo", "792ef0f41a8217c90872b115ed8a41c213490284", "Go", from_gomod),
    ("Gemfile.lock", "OWASP/railsgoat", "f5951f13089d85c979de09e7da3c8c0fb982f94a", "RubyGems", from_gemfile),
    ("composer.lock", "composer/composer", "378b34c5e33c71d194f33e1b73a62ba22148ff13", "Packagist", from_composer),
    ("Cargo.lock", "BurntSushi/ripgrep", "b9cd95faf18ed6914b3b20720bb9e5ea4cffa5b9", "crates.io", from_cargo),
    ("micrometer-core/gradle.lockfile", "micrometer-metrics/micrometer", "fa5040b8b8c8c7a4b3834332b261e1b14b62cdbe", "Maven", from_gradle),
    ("src/Api/packages.lock.json", "bitwarden/server", "bd9de93e33b62cd8ad988e1b58f702737f97def9", "NuGet", from_nuget),
]


def same_name(ecosystem, name):
    """Names that a registry takes for one package."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in ("NuGet", "Packagist") else name


def osv_ids(queries):
    """The records that OSV's own database gives for each query."""
    out = [set() for _ in queries]
    todo = list(enumerate(queries))
    while todo:
        part, todo = todo[:500], todo[500:]
        answer = json.loads(fetch("https://api.osv.dev/v1/querybatch", {"queries": [q for _, q in part]}))["results"]
        for (i, q), result in zip(part, answer, strict=True):
            out[i] |= {v["id"] for v in result.get("vulns", [])}
            if result.get("next_page_token"):
                todo.append((i, dict(q, page_token=result["next_page_token"])))
    return out


RECORDS = {}


def record(name):
    if name not in RECORDS:
        try:
            RECORDS[name] = json.loads(fetch("https://api.osv.dev/v1/vulns/" + name))
        except urllib.error.HTTPError:
            RECORDS[name] = {"id": name, "missing": True}
    return RECORDS[name]


def names_of(name):
    r = record(name)
    return {name, *r.get("aliases", []), *r.get("upstream", [])}


def too_new(name):
    """The files are written a while after the database, so a record of the last days can differ."""
    r = record(name)
    changed = r.get("modified", "")[:19]
    return r.get("missing") or not changed or datetime.datetime.now(datetime.UTC) - datetime.datetime.fromisoformat(changed + "+00:00") < RECENT


def agree(row, what, report, queries):
    """Compare findings with OSV. queries maps (name, version) as 1-SEC shows them to an OSV query, or to several."""
    shown, undecided = {}, {}
    for f in report["findings"]:
        kind = undecided if f["kind"] not in ("vulnerable", "malicious") else shown
        kind.setdefault((f["package"], f["version"]), []).append({f["id"], *f.get("aliases", [])})
    keys = sorted(queries)
    flat = [(k, q) for k in keys for q in (queries[k] if isinstance(queries[k], list) else [queries[k]])]
    facts = {k: set() for k in keys}
    for (k, _), ids in zip(flat, osv_ids([q for _, q in flat]), strict=True):
        facts[k] |= ids
    same, missed, extra, open_ones, fresh = 0, [], [], [], 0
    for key, ids in facts.items():
        mine = shown.get(key, [])
        for i in sorted(ids):
            if any(i in names for names in mine) or any(names_of(i) & names for names in mine):
                same += 1
            elif too_new(i):
                fresh += 1
            elif any(names_of(i) & names for names in undecided.get(key, [])):
                open_ones.append(f"{key[0]} {key[1]} {i}")
            elif not record(i).get("withdrawn"):
                missed.append(f"{key[0]} {key[1]} {i}")
        allowed = set(ids)
        for names in mine:
            if names & allowed or any(names & names_of(i) for i in ids):
                continue
            if all(too_new(n) for n in names if not n.startswith("CVE-")):
                fresh += 1
            else:
                extra.append(f"{key[0]} {key[1]} {sorted(names)}")
    stray = sorted(set(shown) - set(facts))
    print(f"{what}: {len(facts)} package versions, {same} records agree, {fresh} changed in the last days, {len(open_ones)} shown as not decided", flush=True)
    for title, rows in (("not decided", open_ones), ("only in OSV", missed), ("only in 1-SEC", extra), ("package not in the list", stray)):
        for line in rows[:40]:
            print(f"  {title}: {line}", flush=True)
    check(row, same > 0 and not missed and not extra and not stray, f"{what}: findings agree with OSV: {same} the same, {len(missed)} only in OSV, {len(extra)} only in 1-SEC, {len(stray)} for other packages")
    return sum(map(len, facts.values()))


def valid_sboms(row, what, command, count):
    """The SBOM files follow the official schemas and hold every package."""
    import jsonschema

    def load(name):
        with open(os.path.join(SCHEMAS, name), encoding="utf-8") as f:
            return json.load(f)
    near = {"http://cyclonedx.org/schema/" + n: load(n) for n in ("spdx.schema.json", "jsf-0.82.schema.json")}
    for form, schema, key, extra in (("cyclonedx", "bom-1.6.schema.json", "components", 0), ("spdx", "spdx-schema.json", "packages", 1)):
        out = os.path.join(WORK, form + ".json")
        scan(*command, "--sbom", form, "--sbom-file", out)
        with open(out, encoding="utf-8") as f:
            doc = json.load(f)
        os.remove(out)
        rules = load(schema)
        checker = jsonschema.validators.validator_for(rules)
        links = jsonschema.RefResolver(rules.get("$id", ""), rules, store=near)
        faults = [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:150]}" for e in checker(rules, resolver=links).iter_errors(doc)]
        have = len([c for c in doc.get(key, []) if c.get("type") != "operating-system"])  # an image names its system too
        # SPDX also lists the project itself.
        check(row, not faults and count <= have <= count + extra, f"{what}: {form} follows its schema and lists {have} of {count} packages {faults[:3]}")


def projects(row, with_data):
    for number, (path, project, commit, ecosystem, read) in enumerate(FILES):
        text = fetch(f"https://raw.githubusercontent.com/{project}/{commit}/{path}").decode()
        folder = os.path.join(WORK, f"p{number}")
        os.makedirs(folder)
        target = os.path.join(folder, os.path.basename(path))
        with open(target, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        what = f"{project} {os.path.basename(path)}"
        code, out, notes = scan("project", folder, "--json", "--data-dir", DATA, *(["--update"] if with_data else []))
        if code not in (0, 2, 3):
            check(row, False, f"{what}: exit code {code}: {notes[-600:]}")
            continue
        report = json.loads(out)
        named = {(same_name(ecosystem, n), v): (n, v) for n, v in read(text)}
        mine = {(p["name"], p["version"]) for p in report["packages"] if p["name"] not in ("stdlib", "toolchain")}
        less, more = sorted(set(named) - mine), sorted(mine - set(named))
        check(row, named and not less and not more, f"{what}: {len(mine)} packages read, {len(named)} in the file; not read: {less[:8]}; not in the file: {more[:8]}")
        for u in report["unchecked"][:6]:
            print(f"  not checked: {u}", flush=True)
        if not with_data:
            continue
        queries = {key: {"package": {"name": n, "ecosystem": ecosystem}, "version": v} for key, (n, v) in named.items()}
        for p in report["packages"]:
            if p["name"] in ("stdlib", "toolchain"):
                queries[(p["name"], p["version"])] = {"package": {"name": p["name"], "ecosystem": "Go"}, "version": p["version"]}
        facts = agree(row, what, report, queries)
        bad = [f for f in report["findings"] if f["kind"] == "malicious" or f["kind"] == "vulnerable" and f["severity"] in ("high", "critical", "unknown")]
        check(row, (code == 2) == bool(bad), f"{what}: exit code {code} with {len(bad)} findings of high severity or above and {facts} records in OSV")
        if number in (0, 4, 10):
            valid_sboms(row, what, ["project", folder, "--data-dir", DATA], len(report["packages"]))
    if not with_data:
        return

    # A whole project with its folders and build files, and the same once more without a network.
    project, commit = FILES[0][1:3]
    folder = os.path.join(WORK, "whole")
    checkout(project, commit, folder)
    code, out, notes = scan("project", folder, "--json", "--data-dir", DATA)
    report = json.loads(out)
    check(row, code == 2 and any(f["path"] == "package-lock.json" for f in report["files"]), f"{project} as a whole: exit code {code}, files {[f['path'] for f in report['files']]}")
    offline = subprocess.run(["sudo", "unshare", "-n", BIN, "scan", "project", folder, "--json", "--data-dir", DATA], capture_output=True, text=True)
    again = json.loads(offline.stdout) if offline.stdout else {}
    check(row, again.get("findings") == report["findings"], f"without a network: exit code {offline.returncode}, {len(again.get('findings', []))} of {len(report['findings'])} findings {offline.stderr[-200:]}")


def checkout(project, commit, folder):
    sh("git", "init", "-q", folder)
    sh("git", "-C", folder, "fetch", "-q", "--depth", "1", f"https://github.com/{project}", commit)
    sh("git", "-C", folder, "checkout", "-q", "FETCH_HEAD")


# --- secrets ---

LETTERS = string.digits + string.ascii_uppercase + string.ascii_lowercase


def letters(n, among=LETTERS):
    return "".join(randomness.choice(among) for _ in range(n))


def github_like():
    """The form that GitHub describes: the last six characters fit the rest."""
    body, n, end = letters(30), 0, ""
    n = binascii.crc32(body.encode())
    while len(end) < 6:
        end, n = LETTERS[n % 62] + end, n // 62
    return "ghp_" + body + end


def planted_secrets(row):
    folder = os.path.join(WORK, "repo")
    os.makedirs(folder)
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.test", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.test")

    def git(*args, ok=True):
        return sh("git", "-C", folder, *args, check_exit=ok, env=env)

    def write(name, text):
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def commit(message):
        git("add", "-A")
        git("commit", "-q", "-m", message)
        return git("rev-parse", "HEAD").stdout.strip()

    key = sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048").stdout
    now = {
        "github_token": github_like(),
        "database_password": letters(18),
        "private_key": key,
    }
    aws_secret = base64.b64encode(randomness.token_bytes(30)).decode()
    past = {"aws_access_key": "AKIA" + letters(16, string.ascii_uppercase + "234567"), "npm_token": "npm_" + github_like()[4:]}
    branch = {"github_token": github_like()}

    git("init", "-q", "-b", "main")
    write("readme.md", "\n".join([
        "Nothing here is a secret:", "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "password = \"${DB_PASSWORD}\"", "password: \"change-me-please\"",
        "postgres://user:password@localhost/db", "commit 89b610969d70d788f8c9769e3fa5b0044f5737ab", "id: 2f1c6f0e-0b67-4c8e-9a55-6f0f2f1f8a11", "sha256:79becb70a6247d277b59c09ca340bbe0349af6aacb5afa90ec349528b53ce2c9", ""]))
    commit("first")
    code, out, _ = scan("secrets", folder, "--history", "--json")
    check(row, code == 0 and not json.loads(out)["findings"], f"samples and hashes: exit code {code}, findings {[f['kind'] for f in json.loads(out)['findings']]}")

    write("deploy/old.env", f"AWS_ACCESS_KEY_ID={past['aws_access_key']}\nAWS_SECRET_ACCESS_KEY={aws_secret}\n")
    write(".npmrc", f"//registry.npmjs.org/:_authToken={past['npm_token']}\n")
    when_planted = commit("settings")
    os.remove(os.path.join(folder, "deploy/old.env"))
    os.remove(os.path.join(folder, ".npmrc"))
    commit("take them out")
    git("checkout", "-q", "-b", "other")
    write("tool.py", f"TOKEN = '{branch['github_token']}'\n")
    on_branch = commit("other work")
    git("checkout", "-q", "main")
    write("app/config.py", f"GITHUB = \"{now['github_token']}\"\n")
    write("app/settings.yml", f"url: postgres://app:{now['database_password']}@db.example.test/app\n")
    write("app/server.key", now["private_key"])
    commit("application")

    values = [*past.values(), aws_secret, *branch.values(), now["github_token"], now["database_password"], *now["private_key"].splitlines()[1:-1]]

    def quiet(what, *texts):
        leaks = sum(v in t for v in values for t in texts)
        check(row, leaks == 0, f"{what}: {leaks} of {len(values)} planted values in the output")

    for packed in (False, True):
        if packed:
            git("gc", "-q", "--aggressive", "--prune=now")
        where = "packed history" if packed else "history"
        code, out, notes = scan("secrets", folder, "--history", "--json")
        report = json.loads(out)
        found = {(f["kind"], p["file"], f.get("only_in_history", False)): p for f in report["findings"] for p in f["places"]}
        want = {("github_token", "app/config.py", False), ("database_password", "app/settings.yml", False), ("private_key", "app/server.key", False),
                ("aws_access_key", "deploy/old.env", True), ("npm_token", ".npmrc", True), ("github_token", "tool.py", True)}
        check(row, code == 2 and want <= set(found) and not report["unchecked"], f"{where}: exit code {code}, not found: {sorted(want - set(found))}, not read: {report['unchecked'][:3]}")
        check(row, set(found) <= want | {("aws_access_key_id", "deploy/old.env", True)}, f"{where}: nothing else was reported: {sorted(set(found) - want)}")
        check(row, found.get(("npm_token", ".npmrc", True), {}).get("commit") == when_planted and found.get(("github_token", "tool.py", True), {}).get("commit") == on_branch,
              f"{where}: the commits that brought them are named")
        check(row, report["commits"] == int(git("rev-list", "--all", "--count").stdout), f"{where}: {report['commits']} commits read")
        quiet(where, out, notes)

    for form in ("table", "sarif"):
        code, out, notes = scan("secrets", folder, "--history", "--format", form)
        quiet(form, out, notes)
    code, out, _ = scan("secrets", folder, "--json")
    check(row, code == 2 and {f["kind"] for f in json.loads(out)["findings"]} == set(now), f"files only: exit code {code}, {sorted(f['kind'] for f in json.loads(out)['findings'])}")
    offline = subprocess.run(["sudo", "unshare", "-n", "sudo", "-u", os.environ.get("USER", "runner"), BIN, "scan", "secrets", folder, "--history", "--json"], capture_output=True, text=True)
    check(row, offline.returncode == 2, f"without a network: exit code {offline.returncode} {offline.stderr[-200:]}")

    known = os.path.join(WORK, "known.txt")
    scan("secrets", folder, "--history", "--write-known-findings", known, "--reason", "made for this test")
    with open(known, encoding="utf-8") as f:
        quiet("list of known findings", f.read())
    code, _, _ = scan("secrets", folder, "--history", "--known-findings", known)
    check(row, code == 0, f"known findings are left out: exit code {code}")

    code, _, notes = scan("secrets", folder, "--install-hook")
    check(row, code == 0, f"the commit hook is written: exit code {code} {notes[-200:]}")
    write("fine.txt", "nothing to see\n")
    git("add", "fine.txt")
    done = git("commit", "-q", "-m", "fine", ok=False)
    check(row, done.returncode == 0, f"a clean commit passes: {done.returncode} {done.stderr[-200:]}")
    fresh = github_like()
    values.append(fresh)
    write("new.py", f"T = '{fresh}'\n")
    git("add", "new.py")
    done = git("commit", "-q", "-m", "key", ok=False)
    check(row, done.returncode != 0 and "new.py" in done.stdout + done.stderr, f"a commit with a key is stopped: {done.returncode}")
    quiet("commit hook", done.stdout, done.stderr)


# --- images ---

DPKG = ["dpkg-query", "-W", "-f", "${db:Status-Status} ${Package} ${Version} ${source:Package} ${source:Version}\n"]
IMAGES = [
    ("debian@sha256:79becb70a6247d277b59c09ca340bbe0349af6aacb5afa90ec349528b53ce2c9", "debian:12", "Debian:12"),
    ("ubuntu@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f", "ubuntu:22.04", "Ubuntu:22.04:LTS"),
    ("alpine@sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48", "alpine:3.19", "Alpine:v3.19"),
    ("python@sha256:14cfc61fc2404da8adc7b1cb1fcb299aefafab22ae571f652527184fbb21ce69", "alpine:3.19", "Alpine:v3.19"),
]
RPM = "almalinux@sha256:980a7a662a9aebb0c177376327a2dd88b7eefec2f8e8fcd0999421d6e9818d2c"


def inside(image, *command):
    return sh("docker", "run", "--rm", "--network", "none", image, *command).stdout


def saved(image):
    sh("docker", "pull", "-q", image)
    target = os.path.join(WORK, image.split("@")[0] + ".tar")
    sh("docker", "tag", image, "onesec-scan-test:saved")
    sh("docker", "save", "-o", target, "onesec-scan-test:saved")
    return target


def system_packages(image, scope):
    """(name, version) to the source package and its version, as the image's own package manager says."""
    if scope.startswith("alpine"):
        text = inside(image, "cat", "/lib/apk/db/installed")
        rows = [dict(line.split(":", 1) for line in block.splitlines() if re.match(r"[PVo]:", line)) for block in text.split("\n\n") if block.strip()]
        listed = set(inside(image, "apk", "info", "-v").split())
        assert listed == {f"{r['P']}-{r['V']}" for r in rows}, "apk lists other packages than its database"
        return {(r["P"], r["V"]): (r.get("o", r["P"]), r["V"]) for r in rows}
    rows = [line.split(" ") for line in inside(image, *DPKG).splitlines()]
    return {(name, version): (source, made) for state, name, version, source, made in rows if state == "installed"}


def images(row):
    for image, scope, ecosystem in IMAGES:
        target = saved(image)
        code, out, notes = scan("image", target, "--json", "--update", "--data-dir", DATA)
        what = image.split("@")[0]
        if code not in (0, 2, 3):
            check(row, False, f"{what}: exit code {code}: {notes[-600:]}")
            continue
        report = json.loads(out)
        want = system_packages(image, scope)
        mine = {(p["name"], p["version"]) for p in report["packages"] if p["scope"] == scope}
        check(row, want and mine == set(want) and report.get("platform") == scope,
              f"{what}: {len(mine)} system packages read as {report.get('platform')}, {len(want)} in the image; differences {sorted(mine ^ set(want))[:8]}")
        for u in report["unchecked"][:6]:
            print(f"  not checked: {u}", flush=True)
        queries = {key: {"package": {"name": source, "ecosystem": ecosystem}, "version": made} for key, (source, made) in want.items()}
        system = dict(report, findings=[f for f in report["findings"] if f["ecosystem"] == scope])
        agree(row, what, system, queries)
        if what == "python":
            pip = {(same_name("PyPI", p["name"]), p["version"]) for p in json.loads(inside(image, "pip", "list", "--format", "json", "--disable-pip-version-check"))}
            have = {(p["name"], p["version"]) for p in report["packages"] if p["scope"] == "pypi"}
            check(row, pip and pip <= have, f"{what}: pip lists {sorted(pip)}, read {sorted(have)}")
        if what in ("debian", "python"):
            valid_sboms(row, what, ["image", target, "--data-dir", DATA], len(report["packages"]))
        os.remove(target)
    # The list of an RPM system is read without rpm and compared with what rpm says.
    code, out, notes = scan("image", saved(RPM), "--json", "--update", "--data-dir", DATA)
    if code not in (0, 2, 3):
        check(row, False, f"almalinux: exit code {code}: {notes[-600:]}")
        return
    report = json.loads(out)
    listed = {tuple(line.split(" ")) for line in inside(RPM, "rpm", "-qa", "--qf", "%{NAME} %|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\n").splitlines() if not line.startswith("gpg-pubkey ")}
    mine = {(p["name"], re.sub("^0:", "", p["version"])) for p in report["packages"] if p["scope"].startswith("almalinux")}
    listed = {(name, re.sub("^0:", "", version)) for name, version in listed}
    check(row, listed and mine == listed, f"almalinux: {len(mine)} packages read, rpm lists {len(listed)}; differences {sorted(mine ^ listed)[:8]}")
    reasons = [u["reason"] for u in report["unchecked"]]
    check(row, not any("no AlmaLinux data" in r for r in reasons), f"almalinux: the packages were compared with its advisories: {len(report['findings'])} findings, {reasons[:3]}")


PARTS = {
    "projects": lambda row: projects(row, True),
    "packages": lambda row: projects(row, False),
    "secrets": planted_secrets,
    "images": images,
}

if __name__ == "__main__":
    part = sys.argv[1]
    try:
        run_row("scan-" + part, lambda: PARTS[part]("scan-" + part))
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
