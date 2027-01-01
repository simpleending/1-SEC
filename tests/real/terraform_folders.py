"""1sec check --files on public Terraform folders as they are, and against their plans.

Usage: terraform_folders.py folders | plans

folders  Whole repositories at fixed commits, without any variable filled in. Every source
         file is read, and the line of each result lies in the resource that it names.
plans    OpenTofu makes a plan with the real AWS provider. Moto stands in for AWS, so no
         account is used. Where the source files say pass or fail, the plan says the same.

Needs: git, and for plans docker and the folder of a Python with moto in MOTO.
"""
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from lib import BIN, check, free_port, run_row, sh, wait

WORK = tempfile.mkdtemp(prefix="terraform-")
TOFU = "ghcr.io/opentofu/opentofu:1.12.16@sha256:12a8249a68cf068713c3d88f1c63431b14313eddda4b38a430e46b4224eedb8e"
REPOSITORIES = {
    "bridgecrewio/terragoat": "729f8da62c6a85ce4af5ad3d123de97776d954c4",
    "futurice/terraform-examples": "c191f7bcb0fa786b68c7b3904b6f3bbb90881fc6",
    "terraform-aws-modules/terraform-aws-vpc": "de96717ffa9ef9315ea14687055c0d53f85db5c6",
    "terraform-aws-modules/terraform-aws-s3-bucket": "65413ddedcd584e8e7601bc72792a827ec773c23",
    "terraform-aws-modules/terraform-aws-security-group": "b3c1b2e8beff9671960f874f5569d77c803b0127",
    "terraform-aws-modules/terraform-aws-rds": "175da043429cbbe41c512f976105719f6d0e538c",
    "hashicorp/learn-terraform-provision-eks-cluster": "20816e4bcc757a242ba9be7544401a22b45b055e",
}


def checkout(project):
    folder = os.path.join(WORK, project.split("/")[1])
    sh("git", "init", "-q", folder)
    sh("git", "-C", folder, "fetch", "-q", "--depth", "1", f"https://github.com/{project}", REPOSITORIES[project])
    sh("git", "-C", folder, "checkout", "-q", "FETCH_HEAD")
    return folder


def scan(folder, path="."):
    started = time.monotonic()
    done = subprocess.run([BIN, "check", "--files", path, "--json"], capture_output=True, text=True, cwd=folder, timeout=600)
    if done.returncode not in (0, 1, 2) or not done.stdout:
        raise RuntimeError(f"exit code {done.returncode}: {(done.stdout + done.stderr)[-800:]}")
    return done.returncode, json.loads(done.stdout), time.monotonic() - started


def blocks(path):
    """The first and last line of each resource. Both stand at the left edge, as the formatter of Terraform writes them."""
    out, open_at = [], None
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            if m := re.match(r'resource\s+"?([\w-]+)"?\s+"?([\w-]+)"?\s*\{(.*)', line):
                open_at = (f"{m[1]}.{m[2]}", number)
                if m[3].strip().endswith("}"):
                    out.append((*open_at, number))
                    open_at = None
            elif open_at and line.startswith("}"):
                out.append((*open_at, number))
                open_at = None
    return out


def folders(row):
    for project in REPOSITORIES:
        folder = checkout(project)
        code, report, took = scan(folder)
        names = [os.path.relpath(os.path.join(at, n), folder).replace(os.sep, "/") for at, _, files in os.walk(folder) for n in files if n.endswith(".tf")]
        places = {n: blocks(os.path.join(folder, n)) for n in names}
        found = [f for f in report["findings"] or [] if f.get("file") in places]
        wrong = [f"{f['file']}:{f.get('line')} {f['resource']}" for f in found if not any(name == f["resource"] and first <= f.get("line", 0) <= last for name, first, last in places[f["file"]])]
        empty = [n for n in names if not re.search(r"^\s*[a-z]\w*[^\n]*\{", re.sub(r"/\*.*?\*/", "", open(os.path.join(folder, n), encoding="utf-8").read(), flags=re.S), re.M)]
        broken = [n for n in report["notes"] or [] if n.get("incomplete") and n.get("file") in places]
        count = collections.Counter(f["status"] for f in found)
        check(row, report["read"].get("terraform") == len(names) - len(empty) and not broken, f"{project}: {report['read']} of {len(names)} files, {len(empty)} without a block, exit code {code}, {took:.1f} s, not read: {broken[:4]}")
        check(row, not wrong, f"{project}: {dict(count)} in {sum(map(len, places.values()))} resources; lines outside of the resource: {wrong[:6]}")
        for f in found[:400]:
            if f["status"] == "fail" and project == "bridgecrewio/terragoat":
                print(f"  {f['file']}:{f['line']} {f['check']} {f['resource']}: {f['detail'][:110]}", flush=True)


PROVIDER = """
  profile = null
  access_key = "test"
  secret_key = "test"
  max_retries = 2
  skip_credentials_validation = true
  skip_requesting_account_id = true
  skip_metadata_api_check = true
  skip_region_validation = true
  s3_use_path_style = true
  endpoints {
%s
  }
"""
SERVICES = "sts ec2 iam s3 rds kms lambda ecr eks elb elasticsearch neptune dynamodb logs cloudwatch sns sqs secretsmanager ssm cloudtrail s3control events".split()

# The repository, the folder, the version of the provider, its other names, what must be changed before a program of today reads it,
# and how many failed checks the plan has at least. The modules are careful, so there nothing may fail.
PLANS = [
    ("bridgecrewio/terragoat", "terraform/aws", "~> 4.67", ["plain_text_access_keys_provider"], [(r'(\btype\s*=\s*)"(string|list|map)"', r"\1\2")], 6),
    ("terraform-aws-modules/terraform-aws-vpc", "examples/complete", None, [], [], 0),
    ("terraform-aws-modules/terraform-aws-s3-bucket", "examples/complete", None, [], [], 0),
    ("terraform-aws-modules/terraform-aws-security-group", "examples/complete", None, [], [], 0),
]


def resources(module, folder, root, where=""):
    """The folder of the source of each module in a plan."""
    out = {where: folder}
    for name, call in module.get("module_calls", {}).items():
        source = call.get("source", "")
        if source.startswith(("./", "../")):
            out |= resources(call.get("module", {}), os.path.normpath(os.path.join(folder, source)).replace(os.sep, "/"), root, f"{where}module.{name}.")
    return out


def plans(row):
    port = free_port()
    log = open(os.path.join(WORK, "moto.log"), "w")
    moto = subprocess.Popen([os.path.join(os.environ["MOTO"], "bin", "moto_server"), "-H", "127.0.0.1", "-p", str(port)], stdout=log, stderr=log)
    address = f"http://127.0.0.1:{port}"
    try:
        wait(lambda: sh("curl", "-s", address, check_exit=False).returncode == 0, 60, 1)
        cache = os.path.join(WORK, "cache")
        os.makedirs(cache)
        for project, path, version, others, changes, least in PLANS:
            what = f"{project} {path}"
            folder = checkout(project)
            at = os.path.join(folder, path)
            for name in os.listdir(at):
                if name.endswith(".tf"):
                    with open(os.path.join(at, name), encoding="utf-8") as f:
                        text = f.read()
                    for old, new in changes:
                        text = re.sub(old, new, text)
                    with open(os.path.join(at, name), "w", encoding="utf-8") as f:
                        f.write(text)
            _, source, _ = scan(folder)
            # Only the copy for the plan gets the address of Moto.
            copy = folder + "-plan"
            shutil.copytree(folder, copy, symlinks=True)
            settings = PROVIDER % "\n".join(f'    {s} = "{address}"' for s in SERVICES)
            with open(os.path.join(copy, path, "zz_trial_override.tf"), "w") as f:
                f.write(f'provider "aws" {{{settings}}}\n' + "".join(f'provider "aws" {{\n  alias = "{o}"\n{settings}}}\n' for o in others))
                f.write('terraform {\n  backend "local" {}\n' + (f'  required_providers {{\n    aws = {{\n      source = "hashicorp/aws"\n      version = "{version}"\n    }}\n  }}\n' if version else "") + "}\n")

            def tofu(*args):
                done = sh("docker", "run", "--rm", "--network", "host", "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{WORK}:{WORK}", "-w", os.path.join(copy, path), "-e", "HOME=/tmp", "-e", f"TF_PLUGIN_CACHE_DIR={cache}",
                          "-e", "AWS_EC2_METADATA_DISABLED=true", "-e", "AWS_CONFIG_FILE=/tmp/config", "--entrypoint", "timeout", TOFU, "300", "tofu", *args, check_exit=False)
                if done.returncode:
                    raise RuntimeError(f"{args[0]} exited {done.returncode}: {done.stdout[-2500:]} {done.stderr[-2500:]}")
                return done
            try:
                tofu("init", "-no-color", "-input=false")
                tofu("plan", "-no-color", "-input=false", "-refresh=false", "-out=plan.bin")
                text = tofu("show", "-json", "plan.bin").stdout
            except RuntimeError as error:
                check(row, False, f"{what}: no plan: {error}")
                continue
            alone = os.path.join(WORK, "json-" + project.split("/")[1])
            os.makedirs(alone)
            with open(os.path.join(alone, "plan.json"), "w") as f:
                f.write(text)
            _, plan, _ = scan(alone, "plan.json")
            sources = resources(json.loads(text)["configuration"]["root_module"], path, copy)
            states = collections.defaultdict(set)  # file folder, resource, check -> what the plan says
            addresses = [c["address"] for c in json.loads(text).get("resource_changes", [])]
            for f in plan["findings"] or []:
                name = re.sub(r"\[[^\]]*\]", "", f["resource"])
                where, kind = name.rsplit(".", 2)[0] + "." if name.count(".") > 1 else "", ".".join(name.rsplit(".", 2)[-2:])
                if where in sources:
                    states[(sources[where], kind, f["check"])].add(f["status"])
            made = {(sources.get((n.rsplit(".", 2)[0] + ".") if n.count(".") > 1 else ""), ".".join(n.rsplit(".", 2)[-2:])) for a in addresses for n in [re.sub(r"\[[^\]]*\]", "", a)]}
            same, open_ones, wrong = collections.Counter(), 0, []
            for f in source["findings"] or []:
                key = (os.path.dirname(f["file"]), f["resource"])
                if key not in made:
                    continue
                said = states.get((*key, f["check"]), set())
                if f["status"] == "unknown":
                    open_ones += 1
                elif f["status"] in said:
                    same[f["status"]] += 1
                elif said != {"unknown"}:
                    wrong.append(f"{f['file']}:{f['line']} {f['check']} {f['resource']}: source {f['status']}, plan {sorted(said) or 'nothing'}")
            mine = {(os.path.dirname(f["file"]), f["resource"], f["check"]): f["status"] for f in source["findings"] or []}
            silent = [f"{k} {sorted(v)}" for k, v in sorted(states.items()) if "fail" in v and mine.get(k) not in ("fail", "unknown")]
            check(row, len(made) > 5 and same["fail"] >= least and not wrong, f"{what}: {len(addresses)} resources in the plan; the same result {dict(same)}, unknown in the source {open_ones}; against the plan: {wrong[:8]}")
            for k, v in sorted(states.items()):
                if "fail" in v:
                    print(f"  the plan: {k}", flush=True)
            check(row, not silent, f"{what}: {sum('fail' in v for v in states.values())} fail in the plan; the source files do not name: {silent[:8]}")
    finally:
        moto.kill()


if __name__ == "__main__":
    part = sys.argv[1]
    run_row("terraform-" + part, lambda: {"folders": folders, "plans": plans}[part]("terraform-" + part))
