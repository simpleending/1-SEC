"""1sec scan image and the engine against the package lists of RPM systems.

Usage: rpm_images.py redhat | suse | host | advisories

1-SEC reads the database without rpm. rpm itself, started in the same image, says
what is installed. The images cover all three forms of the database. host runs the
engine inside living containers, after their package manager changed something.
advisories compares the findings with what the database of OSV answers itself.

Needs: docker, ONESEC_BIN (a static build, because it also runs in the containers).
"""
import json
import os
import re
import stat
import sys
import tempfile
import time

import lib
import project_scan
from lib import BIN, Engine, check, run_row, sh, wait

WORK = tempfile.mkdtemp(prefix="rpm-")
os.chmod(WORK, 0o755)
ASK = ["rpm", "-qa", "--qf", "%{NAME}|%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}|%{ARCH}\n"]
WHERE = "for d in /var/lib/rpm /usr/lib/sysimage/rpm /usr/share/rpm; do for f in rpmdb.sqlite Packages.db Packages; do [ -s $d/$f ] && echo $f; done; done; true"

ROCKY8 = "rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6"
ROCKY9 = "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4"
LEAP15 = "opensuse/leap:15.6@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421"
TUMBLEWEED = "opensuse/tumbleweed@sha256:a86602117460daa69505b8b9f5ceb6c77c2b0f4a5b8b4cf040c476af457bff03"
UBI = "registry.access.redhat.com/"
SUSE = "registry.suse.com/"
# The image, the system as 1-SEC names it, and the file with the packages.
IMAGES = {
    "redhat": [
        (UBI + "ubi8/ubi@sha256:4d3ec8c2caa9f3ae0fb31926c6d8791158ffb2ff80adb953ab558d6e1405bf0d", "rhel:8", "Packages"),
        (UBI + "ubi8/nodejs-20@sha256:7abf4acec0ad770ded216a3cfd45a533998c66056f487b5d5396a98ecbdf0512", "rhel:8", "Packages"),
        (UBI + "ubi9/ubi@sha256:2d21cd0f4df65ece0483d3c4469887d09070077ebef20efb9f3da67016718096", "rhel:9", "rpmdb.sqlite"),
        (UBI + "ubi10/ubi@sha256:ed981255cbea5a1bab30f599846805f28e16c15eb56a8c3d780978cf2fa0c552", "rhel:10", "rpmdb.sqlite"),
        (ROCKY8, "rocky:8", "Packages"),
        (ROCKY9, "rocky:9", "rpmdb.sqlite"),
    ],
    "suse": [
        (LEAP15, "opensuse:15.6", "Packages.db"),
        ("opensuse/leap:16.0@sha256:b94821957cddbf502a3fbdccc750fe5d8e5cdf939b21d519af7f39e6b6de03f8", "opensuse:16.0", "Packages.db"),
        (TUMBLEWEED, "opensuse:tumbleweed", "Packages.db"),
        (SUSE + "bci/bci-base:15.7@sha256:e3f4829885ac6b92665deb6a556e29d99efd540d4116adfbcca1b9c3cffc54b8", "suse:15.7", "Packages.db"),
        (SUSE + "bci/bci-base:16.0@sha256:8d4bde26de51440c269af1d0326193297a0a36b8060435ee5eba0a455c47fe8e", "suse:16.0", "Packages.db"),
        (SUSE + "bci/nodejs:22@sha256:cd70336882f4fa23a15f555b789d4970403b4eab1282ebe9dceba3ff138ad955", "suse:15.7", "Packages.db"),
    ],
}
# The guide says that these are named as not known.
OTHERS = [
    "fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5",
    "amazonlinux:2023@sha256:e07470f44106801bb05869f234fb902712e1aaf5dc6c55d57bfe0c098caab92c",
]


def listed(text):
    """What rpm prints, without the keys that it keeps among the packages."""
    rows = [line.split("|") for line in text.splitlines() if line.count("|") == 2]
    return {(name, re.sub("^0:", "", version), arch) for name, version, arch in rows if name != "gpg-pubkey"}


def scan(image, *options):
    target = os.path.join(WORK, "image.tar")
    sh("docker", "save", "-o", target, image)
    started = time.monotonic()
    done = sh(BIN, "scan", "image", target, "--json", "--data-dir", os.path.join(WORK, "data"), *options, check_exit=False, timeout=1500)
    os.remove(target)
    if done.returncode not in (0, 2, 3):
        raise RuntimeError(f"{image}: exit code {done.returncode}: {done.stderr[-600:]}")
    return done.returncode, json.loads(done.stdout), time.monotonic() - started


def images(row, part):
    for image, scope, form in IMAGES[part]:
        what = re.sub("@.*", "", image)
        try:
            sh("docker", "pull", "-q", image)
            inside = lambda *command: sh("docker", "run", "--rm", "--network", "none", "--entrypoint", "", "-u", "0", image, *command).stdout
            want = listed(inside(*ASK))
            forms = inside("sh", "-c", WHERE).split()
            sh("docker", "tag", image, "onesec-rpm:trial")
            code, report, took = scan("onesec-rpm:trial", "--update")
            mine = {(p["name"], re.sub("^0:", "", p.get("version", "")), p.get("arch", "")) for p in report["packages"] if p["scope"] == scope}
            check(row, forms[:1] == [form], f"{what}: rpm keeps its packages in {forms}")
            check(row, len(want) > 20 and mine == want and report.get("platform") == scope,
                  f"{what}: {len(mine)} packages read as {report.get('platform')}, rpm lists {len(want)}; only one of both: {sorted(mine ^ want)[:8]} ({took:.0f} s)")
            reasons = [u["reason"] for u in report["unchecked"]]
            system = [f for f in report["findings"] if f["ecosystem"] == scope]
            check(row, not any("there is no" in r or "could not be fetched" in r for r in reasons), f"{what}: compared with the advisories of its maker: {len(system)} findings; not checked: {reasons[:4]}")
        except Exception as error:
            check(row, False, f"{what}: did not finish: {str(error)[-700:]}")
        sh("docker", "rmi", "-f", image, check_exit=False)
    if part == "suse":
        for image in OTHERS:
            what = re.sub("@.*", "", image)
            sh("docker", "pull", "-q", image)
            sh("docker", "tag", image, "onesec-rpm:trial")
            code, report, _ = scan("onesec-rpm:trial")
            check(row, code == 3 and any("not known here" in u["reason"] for u in report["unchecked"]), f"{what}: exit code {code}, {[u['reason'] for u in report['unchecked']][:3]}")
    if part == "redhat":
        changed_image(row)


PRODUCTS = ["Server {}-LTSS", "Server for SAP Applications {}", "High Performance Computing {}-LTSS", "High Performance Computing {}-ESPOS", "Installer Updates {}", "Live Patching {}", "Workstation Extension {}",
            "High Availability Extension {}"] + ["Module for " + m + " {}" for m in ("Basesystem", "Server Applications", "Development Tools", "Desktop Applications", "Package Hub", "Public Cloud", "Containers", "Python 3",
                                                                                     "Legacy", "Web and Scripting", "HPC", "Transactional Server", "SAP Applications")]
# An image, the system, and its names at OSV. The older ones have findings for sure.
JUDGED = [
    ("opensuse/leap:15.3@sha256:ce397977a1a7735cdaf662dcc98039c5083e69054788b24e7d6a92c19f190fcd", "opensuse:15.3", ["openSUSE:Leap 15.3"]),
    (SUSE + "suse/sle15:15.5@sha256:b1df9c4c96fea213cf91cd12a1ec9f62427d6418b0c5dccb99a5be6b0fd59479", "suse:15.5",
     ["SUSE:Linux Enterprise " + p.format("15 SP5") for p in PRODUCTS] + ["SUSE:Package Hub 15 SP5", "SUSE:Real Time Module 15 SP5"]),
    (ROCKY8, "rocky:8", ["Rocky Linux:8"]),
    (ROCKY9, "rocky:9", ["Rocky Linux:9"]),
    (UBI + "ubi8/nodejs-20@sha256:7abf4acec0ad770ded216a3cfd45a533998c66056f487b5d5396a98ecbdf0512", "rhel:8", ["Red Hat:enterprise_linux:8::baseos", "Red Hat:enterprise_linux:8::appstream"]),
]


def advisories(row, _):
    for image, scope, names in JUDGED:
        what = re.sub("@.*", "", image)
        sh("docker", "pull", "-q", image)
        sh("docker", "tag", image, "onesec-rpm:trial")
        text = sh("docker", "run", "--rm", "--network", "none", "--entrypoint", "", "-u", "0", image, "rpm", "-qa", "--qf", "%{NAME}|%|EPOCH?{%{EPOCH}:}:{}||%{VERSION}-%{RELEASE}|%{SOURCERPM}\n").stdout
        _, report, _ = scan("onesec-rpm:trial", "--update")
        shown = {(p["name"], re.sub("^0:", "", p["version"])): (p["name"], p["version"]) for p in report["packages"] if p["scope"] == scope}
        queries = {}
        rows = [line.split("|") for line in text.splitlines() if line.count("|") == 3]
        # The name of the source file has no epoch. A package of it with the same number shows it: perl-libs 4:5.26.3, not perl-Errno 1.28.
        epochs = {source: epoch for _, epoch, version, source in rows if source.endswith(f"-{version}.src.rpm")}
        for name, epoch, version, source in rows:
            if name == "gpg-pubkey":
                continue
            made = re.fullmatch(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm", source)
            asked = {(name, epoch + version), (made[1], epochs.get(source, epoch) + made[2])}
            queries[shown[(name, re.sub("^0:", "", epoch) + version)]] = [{"package": {"name": n, "ecosystem": e}, "version": v} for n, v in sorted(asked) for e in names]
        system = dict(report, findings=[f for f in report["findings"] if f["ecosystem"] == scope])
        project_scan.agree(row, what, system, queries)
        sh("docker", "rmi", "-f", image, check_exit=False)


def changed_image(row):
    """A layer above changes the database that a layer below holds."""
    for image, scope in ((ROCKY8, "rocky:8"), (ROCKY9, "rocky:9"), (LEAP15, "opensuse:15.6")):
        name = "onesec-rpm-change"
        sh("docker", "rm", "-f", name, check_exit=False)
        sh("docker", "run", "-d", "--name", name, image, "sleep", "infinity")
        sh("docker", "exec", name, "sh", "-ec", CHANGE[scope.split(":")[0]])
        want = listed(sh("docker", "exec", name, *ASK).stdout)
        sh("docker", "commit", name, "onesec-rpm:changed")
        sh("docker", "rm", "-f", name)
        code, report, _ = scan("onesec-rpm:changed")
        mine = {(p["name"], re.sub("^0:", "", p.get("version", "")), p.get("arch", "")) for p in report["packages"] if p["scope"] == scope}
        reasons = [u["reason"] for u in report["unchecked"] if "data" not in u["reason"]]
        check(row, mine == want and not any("newer changes" in r or "another RPM" in r for r in reasons) and any(p[0] == "zsh" for p in mine),
              f"{scope} with zsh added and less taken away: {len(mine)} packages read, rpm lists {len(want)}; only one of both {sorted(mine ^ want)[:8]}; not checked: {reasons[:3]}")


CHANGE = {
    "rocky": "dnf install -qy zsh nginx; rpm -e --nodeps less",
    "opensuse": "zypper -nq install zsh nginx less; rpm -e --nodeps less",
}


def host(row, _):
    """The engine reads the packages of the computer that it runs on."""
    for image, scope in ((ROCKY8, "rocky:8"), (ROCKY9, "rocky:9"), (LEAP15, "opensuse:15.6"), (TUMBLEWEED, "opensuse:tumbleweed")):
        what = re.sub("@.*", "", image)
        box = "onesec-rpm-host"
        folder = tempfile.mkdtemp(dir=WORK)
        os.chmod(folder, 0o777)
        sh("docker", "rm", "-f", box, check_exit=False)
        sh("docker", "run", "-d", "--name", box, "--network", "host", "-v", f"{WORK}:{WORK}", "-v", f"{BIN}:{BIN}:ro", image, "sleep", "infinity")
        sh("docker", "exec", box, "sh", "-ec", CHANGE[scope.split(":")[0]])
        start = os.path.join(folder, "start.sh")
        with open(start, "w") as f:
            f.write(f'#!/bin/sh\nexec docker exec -e ONESEC_API_KEY -e HOME -e NO_COLOR {box} {BIN} "$@"\n')
        os.chmod(start, stat.S_IRWXU)
        lib.BIN = start
        extra = {"exposure": {"enabled": True, "tenant": "ci", "state_dir": os.path.join(folder, "state"), "assets": [{"id": "me", "kind": "host"}], "local_inventory": {"enabled": True, "asset": "me"}}}
        try:
            with Engine(extra=extra, folder=folder) as engine:
                def rows():
                    out, offset = [], 0
                    while True:
                        page = engine.get(f"/api/v1/exposure/components?asset=me&limit=100&offset={offset}")
                        out += page["items"]
                        offset += 100
                        if offset >= page["total"]:
                            return out
                found = wait(rows, 60, 1)
                want = listed(sh("docker", "exec", box, *ASK).stdout)
                mine = {(r["component"]["name"], re.sub("^0:", "", r["component"].get("version", "")), r["component"].get("arch", "")) for r in found if r["component"]["scope"] == scope}
                check(row, len(want) > 20 and mine == want, f"the engine in {what}: {len(mine)} packages of {scope}, rpm lists {len(want)}; only one of both: {sorted(mine ^ want)[:8]}")
                summary = engine.get("/api/v1/exposure")
                me = [a for a in summary.get("assets", []) if a["id"] == "me"]
                check(row, me and me[0].get("state") == "fresh", f"the engine in {what}: {json.dumps(me or summary)[:500]}")
        finally:
            lib.BIN = BIN
            sh("docker", "rm", "-f", box, check_exit=False)


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("rpm-" + part, lambda: {"host": host, "advisories": advisories}.get(part, images)("rpm-" + part, part))
