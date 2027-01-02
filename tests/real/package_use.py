"""1sec scan project --usage against the source of public projects at fixed commits.

Usage: package_use.py go | other

go     Two projects. go list says which packages their own files import, and govulncheck
       which weak functions these files call. Then --govulncheck gets its output, and the
       answers must be its own.
other  JavaScript, Python and Rust. The imports are read here a second way: with a search
       for whole words, and for Python with its own parser and the names in the wheels.

Needs: git, go, govulncheck in PATH (go only), ONESEC_BIN.
"""
import ast
import io
import json
import os
import re
import sys
import tempfile
import urllib.request
import zipfile

from lib import BIN, check, run_row, sh

WORK = tempfile.mkdtemp(prefix="use-")
DATA = os.path.join(WORK, "data")
SKIPPED = {"node_modules", ".git", "vendor", "bower_components", ".venv", "venv", "site-packages", "__pycache__", ".tox", "target"}


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "integration-test"})
    with urllib.request.urlopen(request, timeout=90) as response:
        return response.read()


def checkout(project, commit):
    folder = os.path.join(WORK, project.replace("/", "-"))
    sh("git", "init", "-q", folder)
    sh("git", "-C", folder, "fetch", "-q", "--depth", "1", f"https://github.com/{project}", commit)
    sh("git", "-C", folder, "checkout", "-q", "FETCH_HEAD")
    return folder


def scan(folder, *extra):
    done = sh(BIN, "scan", "project", folder, "--json", *(extra or ("--usage", "--update")), "--data-dir", DATA, check_exit=False, timeout=900)
    if done.returncode not in (0, 2, 3):
        raise RuntimeError(f"exit code {done.returncode}: {done.stderr[-600:]}")
    return json.loads(done.stdout)


def sources(folder, *ends):
    for at, folders, names in os.walk(folder):
        folders[:] = [f for f in folders if f not in SKIPPED]
        for name in names:
            if name.endswith(ends):
                path = os.path.join(at, name)
                if not os.path.islink(path):
                    yield os.path.relpath(path, folder), path


# --- Go ---

def json_stream(text):
    decoder, at = json.JSONDecoder(), 0
    while at < len(text):
        value, at = decoder.raw_decode(text, at)
        yield value
        while at < len(text) and text[at].isspace():
            at += 1


def go(row):
    for project, commit in [("caddyserver/caddy", "6d9a83376b5e19b3c0368541ee46044ab284038b"), ("gogs/gogs", "8c21874c00b6100d46b662f65baeb40647442f42")]:
        folder = checkout(project, commit)
        main = re.search(r"^module (\S+)", open(os.path.join(folder, "go.mod")).read(), re.M)[1]
        report = scan(folder)
        imports, left_out = {}, set()  # what the files of this system import, and the files for others
        for p in json_stream(sh("go", "list", "-e", "-json=Dir,Imports,TestImports,XTestImports,IgnoredGoFiles", "./...", cwd=folder, timeout=900).stdout):
            for name in {*p.get("Imports", []), *p.get("TestImports", []), *p.get("XTestImports", [])}:
                imports.setdefault(name, p["Dir"])
            left_out |= {os.path.relpath(os.path.join(p["Dir"], f), folder) for f in p.get("IgnoredGoFiles", [])}
        done = sh("govulncheck", "-format", "json", "-test", "./...", cwd=folder, check_exit=False, timeout=1200)
        records, calls, seen = {}, {}, {}
        for message in json_stream(done.stdout):
            if "osv" in message:
                records[message["osv"]["id"]] = message["osv"]
            if "finding" in message:
                trace = message["finding"]["trace"]
                seen.setdefault(message["finding"]["osv"], set()).add(trace[0]["module"])
                if len(trace) > 1 and trace[0].get("function", "init") != "init" and not trace[0].get("receiver") and trace[1]["module"] == main:
                    where = trace[1].get("position", {})
                    calls.setdefault((message["finding"]["osv"], trace[0]["module"]), set()).add((trace[0]["package"], trace[0]["function"], where.get("filename", "")))
        check(row, done.returncode == 0 and len(imports) > 50 and seen, f"{project}: {len(imports)} imported packages, govulncheck names {len(seen)} records, {len(calls)} with a direct call {done.stderr[-300:]}")

        mine = {}
        for f in report["findings"]:
            if f["ecosystem"] == "go" and f["package"] != "stdlib":
                for name in (f["id"], *f.get("aliases", [])):
                    mine[(name, f["package"])] = f
        # The records themselves. The running Go decides about the standard library there, and go.mod here.
        needed = set(re.findall(r"^\s*(?:require )?(\S+) v\S+", open(os.path.join(folder, "go.mod")).read(), re.M))
        theirs = {(i, m) for i, modules in seen.items() for m in modules if m in needed}
        lost = sorted(theirs - set(mine))
        check(row, theirs and not lost, f"{project}: {len(theirs)} records of govulncheck for modules in go.mod, not shown by 1-SEC: {lost[:6]}")
        more = sorted((i, m) for i, m in mine if i.startswith("GO-") and i not in seen)
        print(f"{project}: only in 1-SEC: {more}", flush=True)

        states, wrong, explained = {}, [], []
        for (name, module), f in sorted(mine.items()):
            if name not in records:
                continue
            use = f.get("use") or {"state": "not known"}
            states[use["state"]] = states.get(use["state"], 0) + 1
            weak = {i["path"]: i.get("symbols", []) for a in records[name]["affected"] if a["package"]["name"] == module for i in a.get("ecosystem_specific", {}).get("imports", [])}
            direct = [p for p in imports if p in weak]
            of_module = [p for p in imports if (p == module or p.startswith(module + "/")) and not any(len(n) > len(module) and (p == n or p.startswith(n + "/")) for n in needed)]
            want = {"imported", "weak_function"} if direct or of_module and not weak else {"other_parts"} if of_module else {"no_import_seen"}
            if use["state"] not in want:
                files = {p.rsplit(":", 1)[0] for p in use.get("places", [])}
                if files and files <= left_out:
                    explained.append(f"{name} {module}: {use['state']} only in files for another system: {sorted(files)[:2]}")
                else:
                    wrong.append(f"{name} {module}: {use}, go list: weak parts {direct}, other parts {of_module[:3]}")
            for package, function, _ in calls.get((name, module), ()):
                if not weak.get(package):
                    explained.append(f"{name}: the record names no functions, so govulncheck counts every call, such as {package}.{function}")
                elif use["state"] != "weak_function" or not any(x.endswith("." + function) for x in use.get("functions", [])) and len(use.get("functions", [])) < 5:
                    wrong.append(f"{name}: govulncheck sees a call of {package}.{function}, 1-SEC says {use}")
            if use["state"] == "weak_function":
                for place in use["places"]:
                    path, line = place.rsplit(":", 1)
                    text = open(os.path.join(folder, path)).read().splitlines()[int(line) - 1]
                    if not any(x.split(".")[-1] in text for x in use["functions"]):
                        wrong.append(f"{name}: {place} does not name {use['functions']}: {text.strip()[:80]}")
                if (name, module) not in calls:
                    explained.append(f"{name} {module}: {use['functions']} at {use['places'][:2]} is written in the source, but govulncheck reports no direct call")
        for line in explained:
            print(f"  explained: {line}", flush=True)
        check(row, states and not wrong, f"{project}: {states}; against go list and govulncheck: {wrong[:6]}")

        with open(os.path.join(WORK, "calls.json"), "w") as f:
            f.write(done.stdout)
        second = scan(folder, "--govulncheck", os.path.join(WORK, "calls.json"))
        reached = {}
        for message in json_stream(done.stdout):
            if "finding" in message:
                first = message["finding"]["trace"][0]
                key = (message["finding"]["osv"], first["module"], first.get("version", "").lstrip("v"))
                reached[key] = reached.get(key, False) or "function" in first
        states, wrong = {}, []
        for f in second["findings"]:
            keys = [k for k in reached if k[0] in (f["id"], *f.get("aliases", [])) and k[1:] == (f["package"], f["version"].lstrip("v"))]
            want = None if f["ecosystem"] != "go" or not keys else "called" if any(reached[k] for k in keys) else "no_call_seen"
            state = (f.get("use") or {}).get("state")
            states[state] = states.get(state, 0) + 1
            if state != want:
                wrong.append((f["id"], f["package"], state, want))
            for place in (f.get("use") or {}).get("places", []):
                if not os.path.exists(os.path.join(folder, place.rsplit(":", 1)[0])):
                    wrong.append((f["id"], place, "no such file"))
        check(row, states.get("called") and states.get("no_call_seen") and not wrong and len(second["findings"]) == len(report["findings"]), f"{project} with --govulncheck: {states}, no finding is left out, not as govulncheck says: {wrong[:5]}; {second.get('usage_notes')}")


# --- JavaScript, Python, Rust ---

def wheel_names(name, version):
    """The names that the built package puts into the folder of packages, or nothing without a wheel."""
    files = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
    wheels = sorted((f["size"], f["url"]) for f in files if f["packagetype"] == "bdist_wheel")
    if not wheels or wheels[0][0] > 60 << 20:
        return set()
    names = set()
    for path in zipfile.ZipFile(io.BytesIO(fetch(wheels[0][1]))).namelist():
        first, _, rest = path.partition("/")
        if first.endswith((".dist-info", ".data")) or first.startswith("_") and not rest:
            continue
        names.add(first if rest else re.split(r"\.", first)[0])
    return names - {"tests", "test", "docs"}


def python_imports(folder):
    """Every module name that a file imports, to the places."""
    out = {}
    for name, path in sources(folder, ".py"):
        try:
            tree = ast.parse(open(path, encoding="utf-8").read())
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            for module in [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module and not node.level else []:
                out.setdefault(module.split(".")[0], []).append(f"{name}:{node.lineno}")
    return out


def word_places(folder, pattern, ends):
    """Lines that fit, without those that begin as a comment."""
    out = []
    for name, path in sources(folder, *ends):
        for number, line in enumerate(open(path, encoding="utf-8", errors="replace").read().split("\n"), 1):
            if re.search(pattern, line) and not re.match(r"\s*(//|\*|/\*)", line):
                out.append(f"{name}:{number}")
    return out


def rust_roots(text):
    """For each line the names that a path begins with. use a::{b, c::d} begins with a alone."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), re.sub(r"(?m)^[ \t]*//.*", "", text), flags=re.S)

    def use(m):
        depth, out, start = 0, [], True
        for token in re.finditer(r"\w+|::|[{},]|\n|.", m[1], re.S):
            t = token[0]
            if t == "{" and not start:
                depth += 1
            elif t == "}" and depth:
                depth -= 1
            elif t == "," and not depth:
                start = True
            if t.strip() and t not in "{},::":
                out.append(t + ";;" if start and not depth and t != "crate" else "")
                start = False
            elif t == "\n":
                out.append(t)
        return "".join(out)
    text = re.sub(r"(?m)^[ \t]*(?:pub(?:\([\w ]+\))?\s+)?use\s+([^;]+);", use, text)
    for number, line in enumerate(text.split("\n"), 1):
        roots = set(re.findall(r"(\w+);;|(?<![\w:.>])(\w+)\s*::|\bextern crate (\w+)", line))
        if roots:
            yield number, {x for r in roots for x in r if x}


SCRIPTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")


def other(row):
    for project, commit in [("louislam/uptime-kuma", "cf10e26affea94130750dbd21e524f6ac8192461"), ("matrix-org/synapse", "29638220ab31aea16cd3da073025e9cb734628d5"),
                            ("rust-lang/mdBook", "92afe9bd3c220eded410b91bffe8cf17d1eca129"), ("svenstaro/miniserve", "deccf51216ef0de54d61f938cae9f240c993522e"),
                            ("paperless-ngx/paperless-ngx", "6b17ba29342469220f59abec658910535ff05476")]:
        folder = checkout(project, commit)
        report = scan(folder)
        modules, rust = None, [(f"{name}:{number}", roots) for name, path in sources(folder, ".rs") for number, roots in rust_roots(open(path, encoding="utf-8").read())]
        for language in ("npm", "pypi", "crates.io"):
            packages = {}
            for f in report["findings"]:
                if f["ecosystem"] == language and "use" in f:
                    packages[(f["package"], f["version"])] = f
            if not packages:
                continue
            wrong, skipped, count = [], [], {}
            for (name, version), f in sorted(packages.items()):
                lock = {os.path.dirname(x) for x in f["files"]}
                if len(lock) != 1:
                    skipped.append(name)
                    continue
                under = lock.pop() + "/"  # the part of the project that the lock file is for
                if language == "npm":
                    places = word_places(folder, rf"(\bfrom|\bimport|\brequire)\s*\(?\s*['\"]{re.escape(name)}(/[^'\"]*)?['\"]", SCRIPTS)
                elif language == "crates.io":
                    word = name.replace("-", "_")
                    places = [p for p, names in rust if word in names]
                else:
                    modules = python_imports(folder) if modules is None else modules
                    names = wheel_names(name, version)
                    if not names:
                        skipped.append(name)
                        continue
                    places = [p for n in names for p in modules.get(n, [])]
                places = [p for p in places if under == "/" or p.startswith(under)]
                state = f["use"]["state"]
                count[state] = count.get(state, 0) + 1
                named = set(f["use"].get("places", []))
                if (state == "imported") != bool(places):
                    wrong.append(f"{name}: 1-SEC {state} {sorted(named)[:2]}, here {places[:3]}{' ' + str(sorted(names)) if language == 'pypi' else ''}")
                elif not named <= set(places):
                    wrong.append(f"{name}: these places are not here: {sorted(named - set(places))[:3]}, but {places[:3]}")
            check(row, sum(count.values()) > 1 and not wrong, f"{project}, {language}: {len(packages)} packages with findings, {count}, not compared {skipped}; different: {wrong[:8]}")


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("use-" + part, lambda: {"go": go, "other": other}[part]("use-" + part))
