"""Results of `1sec check` and `1sec scan project` against the programs and formats of others.

Usage: reports.py formats | stacks | vex | epss

formats  SARIF, CSV and HTML of `1sec check --files`. The SARIF is judged by the
         official schema. Then --new-only, accepted findings and the exit codes.
stacks   Public CloudFormation templates of AWS, with and without five planted faults.
         cfn-lint says that they are still valid, and Trivy is the second opinion.
vex      A statement made by vexctl of OpenVEX on the packages of a real npm project.
epss     The scores beside findings against what the interface of FIRST answers.

Needs: ONESEC_BIN. SARIF_SCHEMA for formats, TEMPLATES and trivy and cfn-lint for stacks,
npm for vex and epss, vexctl for vex. Python packages: report-requirements.txt.
"""
import collections
import copy
import csv
import html.parser
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

from lib import BIN, Engine, check, run_row, sh, wait

WORK = tempfile.mkdtemp(prefix="reports-")
ROW = sys.argv[1].upper()


def write(name, content):
    path = os.path.join(WORK, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(content if isinstance(content, str) else json.dumps(content, indent=1))
    return path


def files(folder, *options):
    """The exit code and the output of one check of files."""
    done = subprocess.run([BIN, "check", "--files", ".", *options], cwd=folder, capture_output=True, text=True, timeout=300)
    return done.returncode, done.stdout, done.stderr


POD = """apiVersion: v1
kind: Pod
metadata:
  name: driver
spec:
  containers:
    # 1sec:skip k8s-privileged the storage driver mounts disks
    - name: disks
      image: example.com/disks:{{ .Values.tag }}
      securityContext: {privileged: true}
    - name: other
      image: example.com/other:1.2
      securityContext:
        privileged: true
"""
NAMES = ["=cmd", "<script>alert(1)</script>"]


def formats():
    import jsonschema
    folder = os.path.join(WORK, "project")
    write("project/pod.yaml", POD)
    docker = write("project/web/Dockerfile", "FROM alpine:3.24\nENV DB_PASSWORD=made-up-value-31\nRUN id\n")
    write("project/names.yaml", "".join(f"---\napiVersion: v1\nkind: Pod\nmetadata: {{name: {json.dumps(n)}}}\nspec: {{hostPID: true, containers: [{{name: a, image: 'x:1'}}]}}\n" for n in NAMES))
    code, text, _ = files(folder, "--json")
    truth = json.loads(text)
    found = truth["findings"]
    states = collections.Counter(f["status"] for f in found)
    check(ROW, code == 1 and states["fail"] >= 5 and states["unknown"] >= 1 and states["skipped"] == 1, f"the files give {dict(states)}, exit code {code}")
    skipped = [f for f in found if f["status"] == "skipped"][0]
    other = [f for f in found if f["check"] == "k8s-privileged" and f["status"] == "fail"]
    check(ROW, "storage driver" in skipped["reason"] and len(other) == 1, "the comment accepts one container, and the other one is still a fail")

    code, text, _ = files(folder, "--format", "sarif")
    sarif = json.loads(text)
    with open(os.environ["SARIF_SCHEMA"]) as f:
        validator = jsonschema.Draft4Validator(json.load(f), format_checker=jsonschema.FormatChecker())
    wrong = [f"{'/'.join(map(str, e.absolute_path))}: {e.message}"[:200] for e in validator.iter_errors(sarif)]
    check(ROW, code == 1 and not wrong, f"the official schema accepts the SARIF {wrong[:5]}")
    broken = copy.deepcopy(sarif)
    del broken["runs"][0]["tool"]
    check(ROW, bool(list(validator.iter_errors(broken))), "the same schema refuses a SARIF without its tool")
    run = sarif["runs"][0]
    rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
    places = sorted((r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["locations"][0]["physicalLocation"]["region"]["startLine"]) for r in run["results"])
    check(ROW, places == sorted((f["check"], f["file"], f["line"]) for f in found) and {p[0] for p in places} <= rules, f"SARIF has the same {len(places)} findings at the same places")
    line = open(docker).read().split("\n")[[p[2] for p in places if p[0] == "docker-secret-value"][0] - 1]
    check(ROW, line.startswith("ENV DB_PASSWORD"), f"the line in the SARIF is the one with the fault: {line.split('=')[0]}")
    kinds = collections.Counter("skipped" if r.get("suppressions") else "unknown" if r.get("kind") == "open" else "fail" for r in run["results"])
    check(ROW, kinds == states, f"accepted and unknown are marked in the SARIF {dict(kinds)}")

    out = os.path.join(WORK, "result.csv")
    files(folder, "--format", "csv", "--output", out)
    with open(out, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    counts = collections.Counter(r["status"] for r in rows if r["status"] in states)
    passed = {r["check"] for r in rows if r["status"] == "pass"}
    check(ROW, counts == states and passed and not passed & {f["check"] for f in found}, f"CSV has the same findings {dict(counts)} and {len(passed)} checks that passed")
    start = [c for r in rows for c in r.values() if c[:1] in "=+-@\t" and c]
    check(ROW, not start and any(NAMES[0] in r["resource"] for r in rows), f"no cell starts like a formula {start[:3]}")

    class Page(html.parser.HTMLParser):
        tags, text, outside = collections.Counter(), "", []

        def handle_starttag(self, tag, attrs):
            self.tags[tag] += 1
            self.outside += [v for k, v in attrs if k in ("src", "href") and v and v.startswith(("http:", "https:", "//"))]

        def handle_data(self, data):
            self.text += data
    _, text, _ = files(folder, "--format", "html")
    page = Page()
    page.feed(text)
    check(ROW, not page.tags["script"] and not page.outside and NAMES[1] in page.text, f"the page has no script and loads nothing; the name that looks like one is plain text. Tags: {len(page.tags)}")
    check(ROW, all(f["check"] in page.text and f["detail"] in page.text for f in found), "the page names every finding")
    everything = "".join(files(folder, "--format", form)[1] for form in ("table", "json", "csv", "html", "sarif"))
    check(ROW, "made-up-value-31" not in everything, "the password stands in no format")

    known = os.path.join(WORK, "known.json")
    files(folder, "--json", "--output", known)
    code, text, _ = files(folder, "--json", "--new-only", known)
    check(ROW, code == 0 and not [f for f in json.loads(text)["findings"] if f["status"] == "fail"], f"--new-only without a change: exit code {code}")
    with open(docker) as f:
        before = f.read()
    write("project/web/Dockerfile", "# a comment\n\n" + before + "RUN echo root:made-up-value-32 | chpasswd\n")
    for form, count in (("json", lambda t: [f["check"] for f in json.loads(t)["findings"] if f["status"] == "fail"]),
                        ("sarif", lambda t: [r["ruleId"] for r in json.loads(t)["runs"][0]["results"] if r["level"] != "none" and not r.get("suppressions")]),
                        ("csv", lambda t: [r["check"] for r in csv.DictReader(t.splitlines()) if r["status"] == "fail"])):
        code, text, _ = files(folder, "--format", form, "--new-only", known)
        check(ROW, code == 1 and count(text) == ["docker-set-password"], f"--new-only as {form} shows only the new fault, and lines may move: {count(text)}, exit code {code}")
    write("project/pod.yaml", POD.replace(" the storage driver mounts disks", ""))
    code, text, _ = files(folder, "--json")
    again = [f for f in json.loads(text)["findings"] if f["check"] == "k8s-privileged"]
    check(ROW, [f["status"] for f in again] == ["fail", "fail"], "a comment without a reason accepts nothing")
    low = os.path.join(WORK, "low")
    write("low/Dockerfile", "FROM alpine\nUSER 10001\nRUN id\n")
    codes = [files(low)[0], files(low, "--fail-on", "medium")[0]]
    check(ROW, codes == [1, 0], f"a low finding gives exit code {codes[0]}, and with --fail-on medium {codes[1]}")
    empty = os.path.dirname(write("empty/readme.txt", "nothing\n"))
    check(ROW, files(empty)[0] == 2, "a folder without anything to check is exit code 2")


PLANTED = {
    "S3/compliant-bucket.yaml": [
        ("aws-s3-public-block", "AWS::S3::Bucket ObjectStorageBucket", "        BlockPublicAcls: true\n        BlockPublicPolicy: true\n        IgnorePublicAcls: true\n        RestrictPublicBuckets: true\n",
         "        BlockPublicAcls: false\n        BlockPublicPolicy: false\n        IgnorePublicAcls: false\n        RestrictPublicBuckets: false\n"),
        ("aws-policy-public", "AWS::S3::BucketPolicy ObjectStorageBucketPolicyPolicy", "        Statement:\n          - Action: s3:*\n",
         "        Statement:\n          - Action: s3:GetObject\n            Effect: Allow\n            Principal: '*'\n            Resource: !Sub arn:${AWS::Partition}:s3:::${AppName}-${AWS::Region}-${AWS::AccountId}/*\n          - Action: s3:*\n"),
        ("aws-iam-admin", "AWS::IAM::RolePolicy ObjectStorageReplicationPolicy", "        Statement:\n          - Action:\n              - s3:GetReplicationConfiguration\n",
         "        Statement:\n          - Action: '*'\n            Effect: Allow\n            Resource: '*'\n          - Action:\n              - s3:GetReplicationConfiguration\n"),
    ],
    "RDS/RDS_with_DBParameterGroup.yaml": [("aws-database-encryption", "AWS::RDS::DBInstance MyDB", "      StorageEncrypted: true\n", "      StorageEncrypted: false\n")],
    "EC2/EC2InstanceWithSecurityGroupSample.yaml": [("cloud-network-open-admin", "AWS::EC2::SecurityGroup InstanceSecurityGroup", "          CidrIp: !Ref SSHLocation\n", "          CidrIp: 0.0.0.0/0\n")],
}
# What Trivy calls them. It says nothing about the two policies in these templates.
TRIVY = {"aws-s3-public-block": "AWS-0087", "aws-database-encryption": "AWS-0080", "cloud-network-open-admin": "AWS-0107"}


def trivy(path):
    done = sh("trivy", "config", "--quiet", "--skip-check-update", "--format", "json", path)
    lines = open(path).read().split("\n")
    found = set()
    for result in json.loads(done.stdout).get("Results") or []:
        for m in result.get("Misconfigurations") or []:
            if m["Status"] != "FAIL":
                continue
            # The resource that the line stands in: the last name with two spaces before it.
            at = m.get("CauseMetadata", {}).get("StartLine") or 1
            name = next((x.strip(" :") for x in reversed(lines[:at]) if x.startswith("  ") and x[2:3] not in (" ", "#", "")), "")
            found.add((name, m["ID"]))
    return found


def stacks():
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def short(loader, suffix, node):
        value = loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else loader.construct_sequence(node, True) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node, True)
        if suffix == "GetAtt" and isinstance(value, str):
            value = value.split(".", 1)
        return {suffix if suffix in ("Ref", "Condition") else "Fn::" + suffix: value}
    Loader.add_multi_constructor("!", short)
    Loader.add_constructor("tag:yaml.org,2002:timestamp", lambda loader, node: loader.construct_scalar(node))
    root = os.environ["TEMPLATES"]

    def scan(path):
        done = sh(BIN, "check", "--files", path, "--json", check_exit=False)
        if done.returncode not in (0, 1, 2):
            raise RuntimeError(done.stderr[-500:])
        report = json.loads(done.stdout)
        return {(f["check"], f["resource"], f["status"]) for f in report["findings"]}, report

    for name, faults in PLANTED.items():
        path = os.path.join(root, name)
        with open(path) as f:
            text = f.read()
        before, _ = scan(path)
        fails = sorted(x for x in before if x[2] == "fail")
        check(ROW, not fails, f"{name} as AWS gives it has no fail {fails}; unknown: {len(before) - len(fails)}")
        for finding, resource, old, new in faults:
            changed = text.replace(old, new, 1)
            if changed == text:
                raise RuntimeError(f"{name}: the place for {finding} is not there")
            bad = write("planted/" + finding + ".yaml", changed)
            lint = sh("cfn-lint", "--non-zero-exit-code", "error", "--regions", "us-east-1", "--template", bad, check_exit=False)
            after, _ = scan(bad)
            more = {x for x in after - before if x[2] == "fail"}
            theirs = sorted(i for r, i in trivy(bad) if r == resource.split(" ")[1])
            check(ROW, lint.returncode == 0, f"{finding}: cfn-lint still takes the template {lint.stdout[:300]}")
            check(ROW, more == {(finding, resource, "fail")}, f"{finding}: 1sec names this fault and nothing else {sorted(more)}")
            if finding in TRIVY:
                check(ROW, TRIVY[finding] in theirs, f"{finding}: Trivy has for the same resource {theirs}")
            else:
                print(f"     {finding}: no second opinion, Trivy has for the same resource {theirs}", flush=True)

    same = other = 0
    for folder, _, names in os.walk(root):
        for name in names:
            twin = os.path.join(folder, name.rsplit(".", 1)[0] + ".json")
            if not name.endswith(".yaml") or not os.path.exists(twin):
                continue
            path = os.path.join(folder, name)
            try:
                with open(path) as f, open(twin) as g:
                    equal = json.dumps(yaml.load(f, Loader), sort_keys=True) == json.dumps(json.load(g), sort_keys=True)
            except (yaml.YAMLError, ValueError, TypeError):
                equal = False
            if not equal:
                other += 1
                continue
            (one, a), (two, b) = scan(path), scan(twin)
            same += 1
            if one != two or a["summary"] != b["summary"]:
                check(ROW, False, f"{os.path.relpath(path, root)}: YAML and JSON differ {sorted(one ^ two)[:6]} {a['summary']} {b['summary']}")
    check(ROW, same >= 40, f"{same} templates have the same content as YAML and as JSON and were compared; {other} pairs have other content and were left out")


def project(*packages):
    folder = os.path.join(WORK, "app")
    os.makedirs(folder, exist_ok=True)
    write("app/package.json", {"name": "trial-app", "version": "1.0.0", "private": True})
    sh("npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", *packages, cwd=folder)
    return folder


def fetch(url):
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "integration-test"}), timeout=90) as answer:
                return json.load(answer)
        except OSError:
            if attempt == 4:
                raise
            time.sleep(5 * (attempt + 1))


def vex():
    folder = project("lodash@4.17.15", "minimist@1.2.0")
    sbom = json.loads(sh("npm", "sbom", "--sbom-format", "cyclonedx", cwd=folder).stdout)
    now = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    records = {}
    for name in ("lodash", "minimist"):
        request = urllib.request.Request("https://api.osv.dev/v1/query", json.dumps({"package": {"name": name, "ecosystem": "npm"}}).encode(), {"Content-Type": "application/json", "User-Agent": "integration-test"})
        with urllib.request.urlopen(request, timeout=60) as answer:
            records.update({r["id"]: r for r in json.load(answer)["vulns"]})
    feed = write("feed.json", {"format": "onesec.advisory-snapshot/1", "feed": "osv", "generated_at": now(), "complete": True, "advisories": list(records.values())})

    def statement(name, *words):
        path = os.path.join(WORK, name)
        sh("vexctl", "create", "--author", "Trial Vendor", "--file", path, *words)
        return path
    hide, doubt = "CVE-2021-23337", "CVE-2020-7598"
    documents = [
        statement("not-affected.json", "--product", "pkg:npm/trial-app@1.0.0", "--subcomponents", "pkg:npm/lodash@4.17.15", "--vuln", hide, "--status", "not_affected", "--justification", "vulnerable_code_not_in_execute_path"),
        statement("looking.json", "--product", "pkg:npm/minimist@1.2.0", "--vuln", doubt, "--status", "under_investigation"),
        statement("other-version.json", "--product", "pkg:npm/lodash@4.17.20", "--vuln", "CVE-2020-8203", "--status", "not_affected", "--justification", "component_not_present"),
    ]
    config = {"exposure": {
        "enabled": True, "tenant": "ci", "state_dir": os.path.join(WORK, "state"), "assets": [{"id": "app", "kind": "application"}, {"id": "other-app", "kind": "application"}],
        "feeds": [{"name": "osv", "authority": "aggregator", "path": feed}]}}

    def look(documents):
        config["exposure"]["vex"] = [{"path": p, "assets": ["app"]} for p in documents]
        with Engine(extra=config, folder=WORK) as engine:
            for asset in ("app", "other-app"):
                status, answer = engine.api("POST", "/api/v1/exposure/inventory", {"tenant": "ci", "asset": asset, "format": "cyclonedx-json", "observed_at": now(), "complete": True, "document": sbom})
                if status != 200:
                    raise RuntimeError(f"{asset}: {status} {answer}")
            wait(lambda: [f for f in engine.get("/api/v1/exposure").get("feeds", []) if f.get("records")], 60)
            rows = {}
            for asset in ("app", "other-app"):
                items = engine.get(f"/api/v1/exposure/findings?asset={asset}&limit=200")["items"]
                rows[asset] = {(f["component"]["name"], i): f for f in items for i in {f["advisory"], *f.get("aliases", [])} if i.startswith("CVE-")}
            return rows, engine.get("/api/v1/exposure").get("vex", [])

    plain, _ = look([])
    states = lambda rows: {k: f["status"] for k, f in rows.items()}
    check(ROW, plain["app"][("lodash", hide)]["status"] == "affected" and len(plain["app"]) >= 5, f"without a statement the weakness is open, with {len(plain['app']) - 1} others")
    told, used = look(documents)
    hidden, noted = told["app"][("lodash", hide)], told["app"][("minimist", doubt)]
    check(ROW, hidden["status"] == "not_affected" and hidden["vex"]["justification"] == "vulnerable_code_not_in_execute_path" and hidden["vex"]["document"] == "not-affected.json" and "Trial Vendor" in hidden["vex"]["author"],
          f"the statement of vexctl closes it and stays visible: {hidden['vex']}")
    check(ROW, noted["status"].startswith("affected") and noted["vex"]["status"] == "under_investigation", f"under_investigation leaves it open, with a note: {noted['status']}")
    rest = {k for k in plain["app"] if states(plain["app"])[k] != states(told["app"]).get(k)}
    check(ROW, rest == {("lodash", hide)}, f"only this one changed, also not the one of a statement about another version: {sorted(rest)}")
    check(ROW, states(plain["other-app"]) == states(told["other-app"]), "the asset that the statements are not for is as before")
    check(ROW, [d["statements"] for d in used] == [1, 1, 1] and not any(d["skipped"] for d in used), f"every document was understood {used}")
    again, _ = look([])
    check(ROW, states(again["app"]) == states(plain["app"]), "without the files it is open again")


def epss():
    folder = project("lodash@4.17.15", "minimist@1.2.0", "axios@0.21.0")
    data = os.path.join(WORK, "data")
    sh(BIN, "exposure", "update", "--data-dir", data, "--ecosystem", "npm,KEV", timeout=900)

    def scan():
        done = sh(BIN, "scan", "project", folder, "--json", "--data-dir", data, check_exit=False)
        return done.returncode, json.loads(done.stdout)
    code, without = scan()
    check(ROW, without["findings"] and not without.get("epss_source") and not any(f.get("epss") for f in without["findings"]), "without --epss no score is shown")
    sh(BIN, "exposure", "update", "--data-dir", data, "--ecosystem", "KEV", "--epss", timeout=900)
    after, told = scan()
    check(ROW, after == code and len(told["findings"]) == len(without["findings"]) and "first.org" in told["epss_source"], f"the scores change neither the exit code ({code}) nor the findings, and their source is named")
    day = [d for d in told["data"] if d["name"] == "EPSS"][0]
    date = day["made_at"][:10]
    ids = {i: f for f in told["findings"] for i in [f["id"], *f.get("aliases", [])] if i.startswith("CVE-")}
    answer = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in fetch(f"https://api.first.org/data/v1/epss?cve={','.join(sorted(ids))}&date={date}")["data"]}
    wrong = [i for i, f in ids.items() if i in answer and (not f.get("epss") or abs(f["epss"]["chance"] - answer[i][0]) > 1e-4 or abs(f["epss"]["percentile"] - answer[i][1]) > 1e-4)]
    check(ROW, len(answer) >= 5 and not wrong, f"{len(answer)} scores are those of FIRST for {date}; other: {wrong}")
    unknown = [i for i, f in ids.items() if i not in answer and f.get("epss")]
    check(ROW, not unknown, f"no score is made up for a weakness without one {unknown}")


if __name__ == "__main__":
    run_row(ROW, {"formats": formats, "stacks": stacks, "vex": vex, "epss": epss}[sys.argv[1]])
