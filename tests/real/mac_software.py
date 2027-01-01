"""The software list of a real Mac, compared with Homebrew, system_profiler and Info.plist read by plutil.

Usage on a throwaway Mac: mac_software.py. It changes nothing but its own folder.
"""
import json

from lib import BIN, Engine, check, run_row, sh, wait

ROW = "software of a Mac"


def components(engine):
    rows, total = [], None
    while total is None or len(rows) < total:
        page = json.loads(sh(BIN, "exposure", "--view", "components", "--limit", "100", "--offset", str(len(rows)), "--config", engine.path, env=engine.env()).stdout)
        total = page["total"]
        if total and not page["items"]:
            raise RuntimeError(f"an empty page at {len(rows)} of {total}")
        rows += page["items"]
    return rows


def plist(app, key):
    done = sh("plutil", "-extract", key, "raw", "-o", "-", app + "/Contents/Info.plist", check_exit=False)
    return done.stdout.strip() if done.returncode == 0 else ""


def body():
    print(sh("sw_vers").stdout, sh("uname", "-m").stdout, flush=True)
    print(sh("ls", "-l", "/Applications").stdout, flush=True)
    engine = Engine(extra={"exposure": {"enabled": True, "tenant": "test", "assets": [{"id": "this-mac", "kind": "host"}],
                                        "local_inventory": {"enabled": True, "asset": "this-mac"}}})
    with engine:
        rows = wait(lambda: components(engine), 60, 2)
        print(json.dumps(engine.get("/api/v1/exposure"))[:1500], flush=True)
    print(json.dumps(rows[:3]), flush=True)
    got = {}
    for row in rows:
        c = row["component"]
        got.setdefault(c["scope"], set()).add((c["name"], c.get("version", "")))
    print({k: len(v) for k, v in got.items()}, flush=True)
    macos, brew = got.get("macos", set()), got.get("homebrew", set())

    version = sh("sw_vers", "-productVersion").stdout.strip()
    check(f"{ROW} macOS", ("macos", version) in macos, f"sw_vers says {version}")

    # Homebrew: every formula with every installed version
    truth = {(words[0], v) for words in map(str.split, sh("brew", "list", "--formula", "--versions").stdout.splitlines()) for v in words[1:]}
    check(f"{ROW} Homebrew", len(truth) > 20 and brew == truth, f"{len(brew)} of {len(truth)}; missing {sorted(truth - brew)[:8]}, too many {sorted(brew - truth)[:8]}")

    # Programs: everything that macOS itself finds in /Applications, with the identifier from its Info.plist
    shown = json.loads(sh("system_profiler", "SPApplicationsDataType", "-json").stdout)["SPApplicationsDataType"]
    listed = {a["path"]: a.get("version", "") for a in shown}
    found = {p for p in sh("find", "-L", "/Applications", "-maxdepth", "4", "-name", "*.app", "-prune", "-print", check_exit=False).stdout.splitlines()}
    for path in listed:
        if path.startswith("/Applications/") and ".app/" not in path:
            found.add(path)
        if path.startswith("/System/Volumes/Preboot/Cryptexes/") or path.startswith("/System/Cryptexes/"):
            print("in a cryptex:", path, listed[path], flush=True)
    want = {}
    for app in found:
        name = plist(app, "CFBundleIdentifier").lower()
        if name:
            want[app] = (name, plist(app, "CFBundleShortVersionString") or plist(app, "CFBundleVersion"))
    have = {(name.lower(), version) for name, version in macos}
    missing = sorted((app, want[app]) for app in want if want[app] not in have)
    extra = sorted(have - set(want.values()) - {("macos", version)})
    check(f"{ROW} programs", len(want) >= 5 and not missing and not extra, f"{len(want)} programs in /Applications; missing {missing}, too many {extra}")
    safari = sh("defaults", "read", "/Applications/Safari.app/Contents/Info", "CFBundleShortVersionString", check_exit=False).stdout.strip()
    check(f"{ROW} Safari", safari and ("com.apple.safari", safari) in have, f"defaults read says Safari {safari}")
    for app, (name, v) in sorted(want.items()):
        said = sh("mdls", "-raw", "-name", "kMDItemVersion", app, check_exit=False).stdout
        if said not in ("", "(null)", v):
            print(f"mdls gives another version for {app}: {said}, Info.plist {v}", flush=True)

    # What macOS installed from packages has no place in the two lists above. It is shown, not judged.
    packages = [p for p in sh("pkgutil", "--pkgs").stdout.split() if not p.startswith("com.apple.")]
    print(f"{len(packages)} packages of other makers in pkgutil: {packages[:40]}", flush=True)


if __name__ == "__main__":
    run_row(ROW, body)
