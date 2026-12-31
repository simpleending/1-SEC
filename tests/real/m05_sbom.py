"""M05: syft SBOMs of real packages, real OSV records, through the exposure inventory.

The expected result is OSV's own answer for each package version
(POST /v1/query with a version). The engine gets every record of each package
and must reach the same answer itself.

Needs: syft, npm, pip, docker, ONESEC_BIN.
"""
import datetime
import json
import os
import sys
import tempfile
import urllib.request

from lib import Engine, check, run_row, sh, wait

ROW = "M05-sbom"
WORK = tempfile.mkdtemp(prefix="m05sbom-")
ALPINE = "alpine:3.19.0"


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def osv(body):
    """All records OSV returns for one query."""
    found, token = [], None
    while True:
        payload = dict(body, **({"page_token": token} if token else {}))
        request = urllib.request.Request("https://api.osv.dev/v1/query", json.dumps(payload).encode(),
                                         {"Content-Type": "application/json", "User-Agent": "integration-test"})
        with urllib.request.urlopen(request, timeout=60) as response:
            page = json.load(response)
        found += page.get("vulns", [])
        token = page.get("next_page_token")
        if not token:
            return found


def syft(target, out):
    sh("syft", "scan", target, "-q", "-o", f"cyclonedx-json={out}")
    with open(out) as f:
        return json.load(f)


def packages(sbom):
    """(name, version, OSV ecosystem, OSV package name) of every package in the SBOM."""
    rows = set()
    for c in sbom.get("components", []):
        purl = c.get("purl", "")
        if purl.startswith("pkg:npm/"):
            rows.add((c["name"], c["version"], "npm", c["name"]))
        elif purl.startswith("pkg:pypi/"):
            rows.add((c["name"], c["version"], "PyPI", c["name"]))
        elif purl.startswith("pkg:apk/alpine/"):
            query = dict(q.split("=", 1) for q in purl.split("?", 1)[1].split("&"))
            rows.add((c["name"], c["version"], "Alpine:v3.19", query.get("upstream", c["name"])))
    return sorted(rows)


def main():
    npm, pip = os.path.join(WORK, "web"), os.path.join(WORK, "py")
    os.makedirs(npm)
    with open(os.path.join(npm, "package.json"), "w") as f:
        json.dump({"name": "onesec-ci-sample-project", "version": "0.0.0", "private": True}, f)
    sh("npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "lodash@4.17.15", "minimist@1.2.0", "ms@2.1.3", cwd=npm)
    sh(sys.executable, "-m", "pip", "install", "--quiet", "--no-deps", "--target", pip, "jinja2==2.11.2", "requests==2.19.1", "six==1.17.0")
    sh("docker", "pull", "--quiet", ALPINE)
    assets = {
        "web-app": ("application", "dir:" + npm),
        "py-app": ("application", "dir:" + pip),
        "base-image": ("image", "docker:" + ALPINE),
    }
    sboms = {asset: syft(target, os.path.join(WORK, asset + ".cdx.json")) for asset, (_, target) in assets.items()}

    expected, records = {}, {}
    for asset, sbom in sboms.items():
        rows = packages(sbom)
        print(f"{asset}: syft lists {len(rows)} packages", flush=True)
        for name, version, ecosystem, source in rows:
            query = {"package": {"name": source, "ecosystem": ecosystem}}
            for record in osv(query):
                records[record["id"]] = record
            expected[(asset, name, version)] = {r["id"] for r in osv(dict(query, version=version)) if not r.get("withdrawn")}
    total = sum(map(len, expected.values()))
    # A record can be shown under the CVE it names, so every ID a record gives itself counts.
    same = {i: {i, *r.get("aliases", []), *r.get("upstream", [])} for i, r in records.items()}
    print(f"OSV: {len(records)} records, {total} package-version matches expected", flush=True)

    feed = os.path.join(WORK, "osv-snapshot.json")
    with open(feed, "w") as f:
        json.dump({"format": "onesec.advisory-snapshot/1", "feed": "osv", "generated_at": now(), "complete": True,
                   "advisories": list(records.values())}, f)
    print(f"snapshot file: {os.path.getsize(feed)} bytes", flush=True)

    extra = {"exposure": {
        "enabled": True, "tenant": "ci", "state_dir": os.path.join(WORK, "state"),
        "assets": [{"id": asset, "kind": kind} for asset, (kind, _) in assets.items()],
        "feeds": [{"name": "osv", "authority": "aggregator", "path": feed}],
    }}
    with Engine(extra=extra, folder=WORK) as engine:
        for asset, sbom in sboms.items():
            status, receipt = engine.api("POST", "/api/v1/exposure/inventory", {
                "tenant": "ci", "asset": asset, "format": "cyclonedx-json", "observed_at": now(), "complete": True, "document": sbom})
            check(ROW, status == 200, f"{asset}: syft CycloneDX {sbom.get('specVersion')} imported: {status} {json.dumps(receipt)[:250]}")

        def summary():
            return engine.get("/api/v1/exposure")

        feeds = wait(lambda: [x for x in summary().get("feeds", []) if x.get("records")], 60)
        check(ROW, bool(feeds) and feeds[0].get("rejected") == 0,
              f"advisory feed: {json.dumps(feeds or summary().get('feeds'))[:300]}")

        def findings(asset):
            rows, offset = [], 0
            while True:
                page = engine.get(f"/api/v1/exposure/findings?asset={asset}&limit=200&offset={offset}")
                rows += page["items"]
                offset += 200
                if offset >= page["total"]:
                    return rows

        for asset in assets:
            rows = findings(asset)
            is_open = [r for r in rows if r["status"] in ("affected", "affected_no_fix")]
            missed, extra_rows, matched = [], [], 0
            for (owner, name, version), ids in expected.items():
                if owner != asset:
                    continue
                mine = [r for r in is_open if r["component"].get("name", "").lower() == name.lower() and r["component"].get("version") == version]
                shown = [{r["advisory"], *r.get("aliases", [])} for r in mine]
                for r, names in zip(mine, shown):
                    if not any(names & same.get(i, {i}) for i in ids):
                        extra_rows.append(f"{name} {version} {r['advisory']}")
                for i in sorted(ids):
                    if any(names & same.get(i, {i}) for names in shown):
                        matched += 1
                    else:
                        missed.append(f"{name} {version} {i}")
            wanted = sum(len(ids) for key, ids in expected.items() if key[0] == asset)
            others = {}
            for r in rows:
                if r not in is_open:
                    others[r["status"]] = others.get(r["status"], 0) + 1
            check(ROW, wanted > 0 and not missed and not extra_rows,
                  f"{asset}: OSV matches {wanted} package advisories, engine shows {matched} of them in {len(is_open)} open findings; "
                  f"missed {len(missed)} {missed[:6]}; open but not in OSV's answer {len(extra_rows)} {extra_rows[:6]}; other statuses {others}")
        clean = [r for r in findings("web-app") if r["component"].get("name") == "ms" and r["status"] in ("affected", "affected_no_fix")]
        check(ROW, not clean, f"ms 2.1.3, for which OSV lists nothing: {len(clean)} open findings")


run_row(ROW, main)
