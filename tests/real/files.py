"""`1sec check --files` and `--cluster` against the verdict of the real programs.

Usage: files.py standards | cluster | repeat | docker | evidence | terraform. The first three
need a throwaway cluster (kind) as the current context of kubectl.
"""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile

from lib import BIN, Engine, check, run_row, sh, wait

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FOLDER = tempfile.mkdtemp(prefix="onesec-files-")
IMAGE = "alpine:3.24"


def write(name, content):
    path = os.path.join(FOLDER, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(content if isinstance(content, str) else json.dumps(content, indent=1))
    return path


def scan(*args, allowed=(0, 1)):
    done = sh(BIN, "check", *args, "--json", check_exit=False)
    if done.returncode not in allowed:
        raise RuntimeError(f"1sec check {args} exited {done.returncode}: {(done.stdout + done.stderr)[-1500:]}")
    return json.loads(done.stdout)


def failed(report, **want):
    return {(f["check"], f["resource"]) for f in report["findings"] or [] if f["status"] == "fail" and all(f.get(k) == v for k, v in want.items())}


def kubectl(*args, **kw):
    return sh("kubectl", *args, **kw)


def namespace(name, level):
    if kubectl("get", "namespace", name, check_exit=False).returncode:
        kubectl("create", "namespace", name)
    kubectl("label", "--overwrite", "namespace", name, f"pod-security.kubernetes.io/enforce={level}")
    wait(lambda: kubectl("-n", name, "get", "serviceaccount", "default", check_exit=False).returncode == 0, 30, 1)


STRICT = {
    "automountServiceAccountToken": False,
    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
        "name": "c", "image": IMAGE, "command": ["sleep", "3600"],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
        "resources": {"limits": {"memory": "32Mi"}},
    }],
}


def changed(where, value):
    """The strict pod with one setting changed. None removes it. c stands for the container."""
    spec = copy.deepcopy(STRICT)
    *path, last = where.split(".")
    at = spec
    if path and path[0] == "c":
        at, path = spec["containers"][0], path[1:]
    for key in path:
        at = at.setdefault(key, {})
    if value is None:
        del at[last]
    else:
        at[last] = value
    return spec


def volume(kind, value):
    return changed("volumes", [{"name": "v", kind: value}])


def samples(minor):
    sc, pod = "c.securityContext.", "securityContext."
    out = {
        "strict": STRICT,
        "host-network": changed("hostNetwork", True),
        "host-pid": changed("hostPID", True),
        "host-ipc": changed("hostIPC", True),
        "add-sys-admin": changed(sc + "capabilities.add", ["SYS_ADMIN"]),
        "add-chown": changed(sc + "capabilities.add", ["CHOWN"]),
        "add-bind-port": changed(sc + "capabilities.add", ["NET_BIND_SERVICE"]),
        "drop-nothing": changed(sc + "capabilities", None),
        "drop-some": changed(sc + "capabilities.drop", ["NET_RAW"]),
        "host-path": volume("hostPath", {"path": "/var/log/app"}),
        "host-path-socket": volume("hostPath", {"path": "/run/containerd/containerd.sock"}),
        "empty-dir": volume("emptyDir", {}),
        "config-map": volume("configMap", {"name": "x", "optional": True}),
        "nfs": volume("nfs", {"server": "192.0.2.1", "path": "/"}),
        "projected": volume("projected", {"sources": [{"serviceAccountToken": {"path": "t"}}]}),
        "host-port": changed("c.ports", [{"containerPort": 80, "hostPort": 8080}]),
        "container-port": changed("c.ports", [{"containerPort": 80}]),
        "apparmor-off": changed(pod + "appArmorProfile", {"type": "Unconfined"}),
        "apparmor-default": changed(pod + "appArmorProfile", {"type": "RuntimeDefault"}),
        "selinux-type": changed(pod + "seLinuxOptions", {"type": "spc_t"}),
        "selinux-user": changed(sc + "seLinuxOptions", {"user": "root"}),
        "selinux-container-type": changed(pod + "seLinuxOptions", {"type": "container_t", "level": "s0:c1,c2"}),
        "seccomp-off": changed(pod + "seccompProfile", {"type": "Unconfined"}),
        "seccomp-off-container": changed(sc + "seccompProfile", {"type": "Unconfined"}),
        "seccomp-missing": changed(pod + "seccompProfile", None),
        "seccomp-local": changed(pod + "seccompProfile", {"type": "Localhost", "localhostProfile": "a.json"}),
        "sysctl-bad": changed(pod + "sysctls", [{"name": "kernel.msgmax", "value": "65536"}]),
        "sysctl-good": changed(pod + "sysctls", [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]),
        "escalation": changed(sc + "allowPrivilegeEscalation", True),
        "escalation-missing": changed(sc + "allowPrivilegeEscalation", None),
        "root": changed(pod + "runAsUser", 0),
        "non-root-missing": changed(pod + "runAsNonRoot", None),
        "non-root-off": changed(sc + "runAsNonRoot", False),
    }
    privileged = changed(sc + "privileged", True)
    privileged["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
    out["privileged"] = privileged
    start = copy.deepcopy(STRICT)
    start["initContainers"] = [dict(copy.deepcopy(privileged["containers"][0]), name="i")]
    out["privileged-init"] = start
    if minor >= 35:  # root in a user namespace is allowed since then
        own = changed(pod + "runAsNonRoot", None)
        own["hostUsers"], own["securityContext"]["runAsUser"] = False, 0
        out["root-own-users"] = own
        unmasked = changed(sc + "procMount", "Unmasked")
        unmasked["hostUsers"] = False
        out["proc-mount-own-users"] = unmasked
    if minor >= 34:  # older clusters do not have this rule
        out["probe-host"] = changed("c.livenessProbe", {"httpGet": {"port": 80, "host": "192.0.2.1"}})
        out["probe"] = changed("c.livenessProbe", {"httpGet": {"port": 80}})
    return out


def standards():
    """The cluster refuses a pod exactly when a check of this standard fails."""
    row = "STANDARDS"
    minor = int(re.sub(r"\D", "", json.loads(kubectl("version", "-o", "json").stdout)["serverVersion"]["minor"]))
    for level in ("baseline", "restricted"):
        namespace("level-" + level, level)
    seen = {True: 0, False: 0}
    for name, spec in samples(minor).items():
        path = write(f"standards/{name}.yaml", {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec})
        report = scan("--files", path)
        broken = {f["standard"] for f in report["findings"] if f["status"] == "fail" and f.get("standard")}
        for level, counts in (("baseline", {"baseline"}), ("restricted", {"baseline", "restricted"})):
            done = kubectl("-n", "level-" + level, "apply", "--dry-run=server", "-f", path, check_exit=False)
            refused = "violates PodSecurity" in done.stderr
            if done.returncode and not refused:
                check(row, False, f"{name}: the cluster refuses the sample for another reason: {done.stderr[-300:]}")
                continue
            ours = bool(broken & counts)
            seen[refused] += 1
            said = re.findall(r'PodSecurity "[^"]*": (.*)', done.stderr)
            check(row, ours == refused, f"{name}, {level}: cluster {'refuses' if refused else 'accepts'}, 1sec {'fails' if ours else 'passes'}"
                  + ("" if ours == refused else f" {said} {sorted(failed(report))}"))
    check(row, seen[True] > 20 and seen[False] > 20, f"{seen[True]} refused and {seen[False]} accepted by the cluster, so both sides were tested")


def workload(kind, name, spec, space="files"):
    meta = {"name": name, "namespace": space}
    labels = {"app": name}
    template = {"metadata": {"labels": labels}, "spec": spec}
    if kind == "CronJob":
        spec = {"schedule": "0 0 1 1 *", "suspend": True, "jobTemplate": {"spec": {"template": {"spec": dict(spec, restartPolicy="Never")}}}}
        return {"apiVersion": "batch/v1", "kind": kind, "metadata": meta, "spec": spec}
    body = {"selector": {"matchLabels": labels}, "template": template}
    if kind == "StatefulSet":
        body["serviceName"] = name
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": body}


def objects():
    rbac = "rbac.authorization.k8s.io"
    bad = changed("hostPID", True)
    bad["containers"][0].update(image="alpine", env=[{"name": "DB_PASSWORD", "value": "only-a-test-value-7"}], securityContext={"privileged": True})
    bad.pop("securityContext")
    bad.pop("automountServiceAccountToken")
    role = lambda kind, name, rules, **meta: {"apiVersion": rbac + "/v1", "kind": kind, "metadata": dict(meta, name=name), "rules": rules}
    bind = lambda name, role, who: {"apiVersion": rbac + "/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name},
                                    "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": role}, "subjects": [who]}
    ingress = {"rules": [{"host": "a.test", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "open", "port": {"number": 80}}}}]}}]}
    service = lambda name, kind: {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "files"},
                                  "spec": {"type": kind, "selector": {"app": "good"}, "ports": [{"port": 80}]}}
    rule = {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "files", "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
        workload("Deployment", "good", STRICT), workload("Deployment", "bad", bad), workload("DaemonSet", "bad-daemon", bad),
        workload("StatefulSet", "bad-set", bad), workload("CronJob", "bad-cron", bad), workload("CronJob", "good-cron", STRICT),
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "bad-pod", "namespace": "files"}, "spec": bad},
        service("open", "NodePort"), service("closed", "ClusterIP"),
        {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "plain", "namespace": "files"}, "spec": ingress},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "open", "namespace": "files"}, "spec": {"podSelector": {}, "ingress": [{}]}},
        role("ClusterRole", "onesec-test-all", [rule]), role("Role", "secrets-one", [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["a"], "verbs": ["get"]}], namespace="files"),
        role("ClusterRole", "onesec-test-exec", [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}]),
        bind("onesec-test-admin", "cluster-admin", {"kind": "ServiceAccount", "name": "default", "namespace": "files"}),
        bind("onesec-test-everybody", "onesec-test-exec", {"apiGroup": rbac, "kind": "Group", "name": "system:authenticated"}),
    ]


def account(name, rules):
    """A kubeconfig for a service account, made with the commands of the documentation."""
    path = os.path.join(FOLDER, name + ".conf")
    with open(path, "w") as f:
        f.write(kubectl("config", "view", "--raw", "--minify", "--flatten").stdout)
    os.chmod(path, 0o600)
    if rules:
        write(f"account/{name}.yaml", rules)
        kubectl("apply", "-f", os.path.join(FOLDER, "account", name + ".yaml"))
    token = kubectl("-n", "kube-system", "create", "token", name, "--duration", "1h").stdout.strip()
    kubectl("--kubeconfig", path, "config", "set-credentials", name, "--token", token)
    kubectl("--kubeconfig", path, "config", "set-context", "--current", "--user", name)
    return path, token


def cluster():
    """The same objects as files and in the cluster give the same result."""
    row = "CLUSTER"
    with open(os.path.join(ROOT, "docs", "deployment-check.md"), encoding="utf-8") as f:
        rules = re.search(r"```yaml\n(apiVersion: v1\nkind: ServiceAccount.*?)```", f.read(), re.S).group(1)
    conf, token = account("onesec-check", rules)
    for what in ("secrets", "configmaps"):
        can = kubectl("--kubeconfig", conf, "auth", "can-i", "list", what, "-A", check_exit=False)
        check(row, can.stdout.strip() == "no", f"the account of the documentation may not list {what}")

    for o in objects():
        kubectl("apply", "-f", write(f"cluster/{o['kind']}-{o['metadata']['name']}.yaml", o))
    kubectl("-n", "files", "rollout", "status", "deployment/good", "--timeout=120s")
    wait(lambda: len(json.loads(kubectl("-n", "files", "get", "pods", "-o", "json").stdout)["items"]) >= 5, 60, 1)

    files = failed(scan("--files", os.path.join(FOLDER, "cluster")))
    report = scan("--cluster", "--kubeconfig", conf)
    names = {f"{o['kind']} " + (f"{o['metadata']['namespace']}/" if "namespace" in o["metadata"] else "") + o["metadata"]["name"] for o in objects()}
    running = {(c, r) for c, r in failed(report) if r.split(",")[0] in names and c != "k8s-network-policy-missing"}
    check(row, len(files) > 40 and files == running, f"{len(files)} findings in the files, {len(running)} in the cluster; only files {sorted(files - running)[:6]}; only cluster {sorted(running - files)[:6]}")
    check(row, not [r for _, r in running if "good" in r or "closed" in r or "secrets-one" in r], "the good objects have no finding")
    extra = sorted({r for _, r in failed(report) if r.startswith(("Pod files/", "ReplicaSet files/"))} - {r for _, r in running})
    check(row, not extra, f"pods that are like their owner are not named again {extra[:5]}")
    unread = [n["text"] for n in report["notes"]] + [f["detail"] for f in report["findings"] if f["status"] == "unknown"]
    check(row, not unread, f"with the account of the documentation nothing is unknown, so no other call was made {unread[:3]}")
    system = [f for f in report["findings"] if f.get("system")]
    odd = [f["resource"] for f in system if "kube-" not in f["resource"] and not re.search(r" (cluster-admin|admin|edit|view|system:\S+)$", f["resource"])]
    check(row, system and not odd and report["system"]["fail"] > 0, f"{len(system)} findings of the cluster itself stand apart {odd[:5]}")
    ours = {f["resource"] for f in report["findings"] if not f.get("system") and f["status"] == "fail"}
    defaults = sorted(r for r in ours if re.search(r"(Role|Binding) (system:|kubeadm|kube-system/|kube-public/|cluster-admin|admin$|edit$|view$)", r))
    check(row, not defaults, f"no default role or binding counts as a finding of the user {defaults[:5]}")
    text = json.dumps(report)
    check(row, token not in text and "only-a-test-value-7" not in text, "no key and no password is in the result")

    pod = copy.deepcopy(STRICT)
    pod["containers"][0]["securityContext"]["capabilities"]["add"] = ["SYS_PTRACE"]
    owner = json.loads(kubectl("-n", "files", "get", "replicasets", "-l", "app=good", "-o", "json").stdout)["items"][0]
    disguised = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "disguised", "namespace": "files", "ownerReferences": [
        {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": owner["metadata"]["name"], "uid": owner["metadata"]["uid"], "controller": True}]}, "spec": pod}
    path = write("disguised.yaml", disguised)
    kubectl("apply", "-f", path)
    done = failed(scan("--cluster", "--kubeconfig", conf))
    check(row, ("k8s-capabilities-added", "Pod files/disguised, container c") in done, "a pod that names a harmless owner is found")

    rbac = "rbac.authorization.k8s.io"
    label = {"kubernetes.io/bootstrapping": "rbac-defaults"}
    copied = [
        {"apiVersion": rbac + "/v1", "kind": "ClusterRole", "metadata": {"name": "system:onesec-test", "labels": label}, "rules": [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["*"]}]},
        {"apiVersion": rbac + "/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "system:onesec-test", "labels": label},
         "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": "system:onesec-test"}, "subjects": [{"apiGroup": rbac, "kind": "Group", "name": "system:serviceaccounts"}]}]
    kubectl("apply", "-f", write("copied.yaml", {"apiVersion": "v1", "kind": "List", "items": copied}))
    done = {(f["check"], f["resource"]) for f in scan("--cluster", "--kubeconfig", conf)["findings"] if f["status"] == "fail" and not f.get("system")}
    missing = {("k8s-rbac-exec", "ClusterRole system:onesec-test"), ("k8s-rbac-everyone", "ClusterRoleBinding system:onesec-test")} - done
    check(row, not missing, f"an own role with the name and label of a default one still counts {sorted(missing)}")
    for kind in ("clusterrolebinding", "clusterrole"):
        kubectl("delete", kind, "system:onesec-test")
    done = failed(scan("--cluster", "--kubeconfig", conf))

    sh("docker", "build", "-q", "-t", "onesec-check:test", "-f", write("image/Dockerfile", f"FROM {IMAGE}\nCOPY 1sec /1sec\nUSER 10001\nENTRYPOINT [\"/1sec\"]\n"), os.path.dirname(BIN))
    sh("kind", "load", "docker-image", "onesec-check:test")
    inside = changed("serviceAccountName", "onesec-check")
    inside.update(automountServiceAccountToken=True, restartPolicy="Never")
    inside["containers"][0].update(image="onesec-check:test", imagePullPolicy="Never", command=["/1sec", "check", "--cluster", "--json"], resources={"limits": {"memory": "512Mi"}})
    kubectl("apply", "-f", write("inside.yaml", {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "onesec-inside", "namespace": "kube-system"}, "spec": inside}))
    phase = wait(lambda: (lambda p: p if p in ("Succeeded", "Failed") else None)(kubectl("-n", "kube-system", "get", "pod", "onesec-inside", "-o", "jsonpath={.status.phase}").stdout), 120, 2)
    log = kubectl("-n", "kube-system", "logs", "onesec-inside", check_exit=False).stdout
    there = {x for x in failed(json.loads(log)) if "onesec-inside" not in x[1]} if log.startswith("{") else None
    same = there == done
    check(row, same, f"inside a pod, with the account of the pod, the result is the same (pod {phase}) {'' if same else log[-400:] if there is None else (sorted(there - done)[:5], sorted(done - there)[:5])}")

    few, _ = account("onesec-few", """apiVersion: v1
kind: ServiceAccount
metadata: {name: onesec-few, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: onesec-few}
rules: [{apiGroups: [""], resources: [namespaces, pods], verbs: [list]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: onesec-few}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: onesec-few}
subjects: [{kind: ServiceAccount, name: onesec-few, namespace: kube-system}]
""")
    part = scan("--cluster", "--kubeconfig", few)
    unknown = {f["check"] for f in part["findings"] if f["status"] == "unknown"}
    check(row, {"k8s-rbac-everything", "k8s-service-open", "k8s-network-policy-missing", "k8s-privileged"} <= unknown, f"an account with few rights gives {len(unknown)} unknown checks")
    check(row, ("k8s-privileged", "Pod files/bad-pod, container c") in failed(part), "and still finds what it can read")
    clean = sh(BIN, "check", "--cluster", "--kubeconfig", few, "--fail-on", "high", check_exit=False)
    check(row, clean.returncode == 1, f"exit code {clean.returncode} with a high finding")

    with open(few) as f:
        text = f.read()
    for name, old, new, want in (
        ("wrong key", re.search(r"token: (\S+)", text).group(1), "wrong", "401"),
        ("other authority", re.search(r"    certificate-authority-data: \S+\n", text).group(0), "", "certificate"),
        ("no check of the certificate", re.search(r"certificate-authority-data: \S+", text).group(0), "insecure-skip-tls-verify: true", "insecure-skip-tls-verify"),
    ):
        done = sh(BIN, "check", "--cluster", "--kubeconfig", write("wrong.conf", text.replace(old, new)), check_exit=False)
        check(row, done.returncode == 2 and want in done.stderr, f"{name}: exit {done.returncode}, {done.stderr.strip()[-200:]}")


def repeat():
    """The running engine repeats the check: one alert for a new fault, and none for an old one."""
    row = "REPEAT"
    with open(os.path.join(ROOT, "docs", "deployment-check.md"), encoding="utf-8") as f:
        rules = re.search(r"```yaml\n(apiVersion: v1\nkind: ServiceAccount.*?)```", f.read(), re.S).group(1)
    conf, token = account("onesec-check", rules)
    namespace("repeat", "privileged")
    quiet = copy.deepcopy(STRICT)
    policy = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "closed", "namespace": "repeat"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}
    def pod(name, spec):
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "repeat"}, "spec": spec}
    def bad(name, pid=True):
        spec = copy.deepcopy(STRICT)
        spec["hostPID"] = pid
        spec["containers"][0]["securityContext"] = {"privileged": True}
        return pod(name, spec)
    for name, o in {"policy": policy, "quiet": pod("quiet", quiet), "old": bad("old")}.items():
        kubectl("apply", "-f", write(f"repeat/{name}.yaml", o))

    source = {"type": "cluster_posture", "log_path": conf}
    engine = Engine({"cloud_posture": {}}, {"collectors": {"enabled": True, "state_dir": os.path.join(FOLDER, "state"), "sources": [source]}})
    told = []

    def look(what, restart=True):
        """One look of the engine, and the alerts that it gave."""
        if restart:
            engine.stop()
        engine.start()
        def done():
            status = engine.api("GET", "/api/v1/status")[1]
            return status if (status.get("cluster_posture") or [{}])[0].get("state") in ("current", "partial") else None
        status = wait(done, 120, 1)
        if not status:
            raise RuntimeError(f"{what}: no look within 2 minutes: {engine.tail()}")
        wait(lambda: False, 4, 1)  # time for an alert too many
        every = [a for a in engine.api("GET", "/api/v1/alerts?limit=500")[1]["alerts"] if a["type"].startswith("cluster_")]
        new = [a for a in every if a["id"] not in told]
        told.extend(a["id"] for a in new)
        mine = {(r["check"], r["resource"]) for r in status["cluster_posture"][0]["open"]}
        print(f"  {what}: state {status['cluster_posture'][0]['state']}, {status['cluster_posture'][0]['open_total']} open, alerts {[(a['type'], a['severity'], a['description'][:160]) for a in new]}", flush=True)
        return new, mine, status["cluster_posture"][0], every

    try:
        new, mine, status, _ = look("first", restart=False)
        once = {(c, r) for c, r in failed({"findings": [f for f in scan("--cluster", "--kubeconfig", conf)["findings"] if not f.get("system")]})}
        check(row, status["state"] == "current" and status["open_total"] == len(once) and mine <= once, f"the engine has the same {len(once)} findings as the command")
        check(row, [a["type"] for a in new] == ["cluster_first_look"] and any(f"{r} ({c})" in new[0]["description"] for c, r in mine), "the first look gives one alert that names findings")
        told_by = sh(BIN, "compliance", "--framework", "soc2", "--json", "--port", str(engine.port), "--api-key", engine.key, env=engine.env())
        line = {q["id"]: q["settings"] for q in json.loads(told_by.stdout)["requirements"]}["CC7.1"]
        check(row, len(line) == 1 and "k8s-privileged" in line[0]["failed_checks"] and line[0]["pass"] > 0 and line[0].get("checked_at"), f"the compliance view has the result of the engine {line}")
        new, *_ = look("same again")
        check(row, not new, f"nothing new gives no alert, also after a restart {len(new)}")

        kubectl("apply", "-f", write("repeat/quiet2.yaml", pod("quiet2", quiet)))
        kubectl("apply", "-f", write("repeat/miner.yaml", bad("miner")))
        new, mine, *_ = look("a privileged pod")
        check(row, len(new) == 1 and new[0]["type"] == "cluster_setting" and "Pod repeat/miner" in new[0]["description"] and "k8s-privileged" in new[0]["description"] and "k8s-host-pid" in new[0]["description"] and str(new[0]["severity"]).upper() == "HIGH",
              f"one alert names the new pod with both faults, and the pod without a fault has none {[a['title'] for a in new]}")
        steps = new[0].get("mitigations") or [] if new else []
        check(row, any("privileged" in s for s in steps), f"and says what to do {steps[:2]}")
        kubectl("-n", "repeat", "delete", "pod", "miner", "--now")
        new, mine, status, _ = look("the pod is gone")
        gone = {(r["check"], r["resource"]) for r in status["resolved"]}
        check(row, not new and not [r for _, r in mine if "miner" in r] and ("k8s-privileged", "Pod repeat/miner, container c") in gone, "the findings are closed without an alert")

        kubectl("delete", "clusterrolebinding", "onesec-check")
        engine.stop()
        engine.start()
        state = wait(lambda: next((s["state"] for s in engine.api("GET", "/api/v1/status")[1].get("remote_sources") or [] if s["kind"] == "cluster_posture" and s["state"] != "unknown"), None), 120, 1)
        status = (engine.api("GET", "/api/v1/status")[1].get("cluster_posture") or [{}])[0]
        check(row, state == "partial" and status.get("open_total") == len(once) and {c["result"] for c in status["checks"]} <= {"fail", "unknown"}, f"without its rights the findings stay open and no check passes: {state}, {status.get('open_total')} open")
        kubectl("apply", "-f", os.path.join(FOLDER, "account", "onesec-check.yaml"))

        engine.config["collectors"]["accepted_findings"] = [{"finding": f, "resource": "Pod repeat/guest", "reason": "a trial", "until": "2999-01-01"} for f in ("k8s-privileged", "k8s-host-pid")]
        kubectl("apply", "-f", write("repeat/guest.yaml", bad("guest")))
        new, mine, status, every = look("an accepted pod")
        check(row, not [a for a in new if "guest" in a["description"] and ("k8s-privileged" in a["description"] or "k8s-host-pid" in a["description"])] and status["accepted_total"] == 2, f"accepted findings raise no alert and are counted {status['accepted_total']}")
        with open(engine.log, errors="replace") as f, open(os.path.join(FOLDER, "state", os.listdir(os.path.join(FOLDER, "state"))[0])) as g:
            text = f.read() + g.read() + json.dumps(every) + json.dumps(status)
        check(row, token not in text, "the key of the account is in no log, state file, alert or status")
    finally:
        engine.stop()

    pods = changed("serviceAccountName", "onesec-check")
    config = {"server": {"host": "127.0.0.1", "port": 1780}, "bus": {"data_dir": "/tmp/bus"}, "collectors": {"enabled": True, "state_dir": "/tmp/state", "sources": [{"type": "cluster_posture", "log_path": "pod"}]}}
    sh("docker", "build", "-q", "-t", "onesec-check:test", "-f", write("image/Dockerfile", f"FROM {IMAGE}\nCOPY 1sec /1sec\nUSER 10001\nENTRYPOINT [\"/1sec\"]\n"), os.path.dirname(BIN))
    sh("kind", "load", "docker-image", "onesec-check:test")
    pods.update(automountServiceAccountToken=True, restartPolicy="Never", volumes=[{"name": "tmp", "emptyDir": {}}])
    pods["containers"][0].update(image="onesec-check:test", imagePullPolicy="Never", resources={"limits": {"memory": "512Mi"}}, volumeMounts=[{"name": "tmp", "mountPath": "/tmp"}],
                                 env=[{"name": "HOME", "value": "/tmp"}, {"name": "ONESEC_API_KEY", "value": "only-for-this-trial-" + "0" * 12}],
                                 command=["sh", "-c", "echo \"$CONFIG\" > /tmp/c.json; /1sec up --config /tmp/c.json --quiet --no-color"])
    pods["containers"][0]["env"].append({"name": "CONFIG", "value": json.dumps(config)})
    kubectl("apply", "-f", write("repeat/inside.yaml", {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "onesec-engine", "namespace": "kube-system"}, "spec": pods}))
    kubectl("-n", "kube-system", "wait", "--for=condition=Ready", "pod/onesec-engine", "--timeout=120s")
    def inside():
        done = kubectl("-n", "kube-system", "exec", "onesec-engine", "--", "sh", "-c", 'wget -qO- --header "Authorization: Bearer $ONESEC_API_KEY" http://127.0.0.1:1780/api/v1/status', check_exit=False)
        return (json.loads(done.stdout).get("cluster_posture") or [None])[0] if done.returncode == 0 and done.stdout.startswith("{") else None
    status = wait(inside, 120, 2)
    names = {r["resource"] for r in status["open"]} if status else set()
    check(row, status and status["state"] == "current" and "Pod repeat/old, container c" in names, f"an engine in a pod uses the account of the pod: {status and (status['state'], status['open_total'])} {'' if status else kubectl('-n', 'kube-system', 'logs', 'onesec-engine', check_exit=False).stdout[-800:]}")
    kubectl("-n", "kube-system", "delete", "pod", "onesec-engine", "--now")


def docker():
    """The verdict about the user is that of the built image, and about secrets that of Docker."""
    row = "DOCKERFILE"
    for name, text, root, secret in (
        ("no-user", "FROM {}\nRUN id\n", True, False),
        ("user", "FROM {}\nRUN adduser -D app\nUSER app\n", False, False),
        ("number", "FROM {}\nUSER 10001:10001\n", False, False),
        ("back-to-root", "FROM {}\nUSER 10001\nUSER root\n", True, False),
        ("zero", "FROM {}\nUSER 0:0\n", True, False),
        ("argument", "FROM {}\nARG WHO=10001\nUSER $WHO\n", False, False),
        ("argument-root", "FROM {}\nARG WHO=root\nUSER ${{WHO}}\n", True, False),
        ("stage", "FROM {} AS base\nUSER 10001\nFROM base\nRUN id\n", False, False),
        ("other-stage", "FROM {} AS base\nUSER 10001\nFROM {}\nCOPY --from=base /etc/hostname /x\n", True, False),
        ("secret-env", "FROM {}\nENV DB_PASSWORD=only-a-test-value-7\nUSER 10001\n", False, True),
        ("secret-arg", "FROM {}\nARG API_TOKEN\nUSER 10001\n", False, True),
        ("continued", "FROM {}\nRUN id \\\n  # a comment\n  && true\nUSER 10001\n", False, False),
        ("no-here-document", "FROM {}\nUSER 10001\nRUN echo 'a<<VERSION>>' | sed 's/<<VERSION>>/1/'\nUSER root\n", True, False),
        ("here-document", "FROM {}\nUSER 10001\nRUN <<END\nid\nEND\nCOPY <<END /x\nUSER root\nEND\n", False, False),
        ("two-backslashes", "FROM {}\nUSER 10001\nRUN echo a\\\\\nUSER root\n", True, False),
        ("other-escape", "# escape=`\nFROM {}\nUSER 10001\nRUN echo a\\\nUSER root\n", True, False),
        ("onbuild", "FROM {}\nUSER 10001\nONBUILD USER root\n", False, False),
        ("split-user", "FROM {}\nUSER 10001\nUS\\\nER ro\\\not\n", True, False),
    ):
        path = write(f"docker/{name}/Dockerfile", text.format(IMAGE, IMAGE))
        sh("docker", "build", "-q", "-t", "onesec-file:test", os.path.dirname(path))
        user = sh("docker", "image", "inspect", "-f", "{{.Config.User}}", "onesec-file:test").stdout.strip().split(":")[0]
        warned = "SecretsUsedInArgOrEnv" in (lambda d: d.stdout + d.stderr)(sh("docker", "build", "--check", os.path.dirname(path), check_exit=False))
        found = {c for c, _ in failed(scan("--files", path))}
        real = user in ("", "0", "root")
        check(row, real == root == ("docker-root-user" in found), f"{name}: the image runs as {user or 'root (not set)'}, 1sec says {'root' if 'docker-root-user' in found else 'not root'}")
        check(row, warned == secret == bool(found & {"docker-secret-value", "docker-secret-argument"}), f"{name}: Docker {'warns' if warned else 'does not warn'} about a secret, 1sec found {sorted(found)}")


PLAN = """
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
provider "aws" {
  region = "us-east-1"
  access_key = "test"
  secret_key = "test"
  skip_credentials_validation = true
  skip_requesting_account_id = true
  skip_metadata_api_check = true
}
variable "kms" { default = true }
resource "aws_security_group" "bad" {
  name = "bad"
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "good" {
  name = "good"
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["192.0.2.0/24"]
  }
}
resource "aws_ebs_volume" "bad" {
  availability_zone = "us-east-1a"
  size = 1
  encrypted = false
}
resource "aws_ebs_volume" "account" {
  availability_zone = "us-east-1a"
  size = 1
}
resource "aws_ebs_volume" "good" {
  availability_zone = "us-east-1a"
  size = 1
  encrypted = var.kms
}
resource "aws_kms_key" "bad" { count = 2 }
resource "aws_kms_key" "good" { enable_key_rotation = true }
resource "aws_sns_topic" "later" { name = "later" }
resource "aws_sns_topic_policy" "later" {
  arn = aws_sns_topic.later.arn
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = "*", Action = "sns:Publish", Resource = aws_sns_topic.later.arn }] })
}
"""


def evidence():
    """`1sec compliance` with saved results: a fault is red, a right file is a pass, and no result is none."""
    row = "COMPLIANCE"
    def lines(*results):
        done = sh(BIN, "compliance", "--framework", "iso27001", "--json", "--port", "1", "--timeout", "1s", *(x for r in results for x in ("--result", r)))
        return {q["id"]: q["settings"] for q in json.loads(done.stdout)["requirements"]}
    def saved(name, text):
        folder = os.path.dirname(write(f"{name}/Dockerfile", text))
        out = os.path.join(FOLDER, name + ".json")
        sh(BIN, "check", "--files", folder, "--json", "--output", out, check_exit=False)
        return out
    bad, good = saved("bad-image", f"FROM {IMAGE}\nENV DB_PASSWORD=made-up-value-31\nRUN id\n"), saved("good-image", f"FROM {IMAGE}\nUSER 10001\nRUN id\n")
    red, green, none = lines(bad)["A.8.9"], lines(good)["A.8.9"], lines()
    check(row, len(red) == 1 and "docker-root-user" in red[0]["failed_checks"] and red[0].get("checked_at"), f"the planted fault is named {red}")
    check(row, len(green) == 1 and not green[0]["failed_checks"] and green[0]["pass"] > 0, f"the right file has only passes {green}")
    check(row, "docker-secret-value" in lines(bad)["A.5.17"][0]["failed_checks"], "the password in the file counts for the requirement about secrets")
    check(row, none and not any(none.values()), "without a result there is no pass anywhere")
    with open(good) as f:
        old = json.load(f)
    old["made_at"] = "2020-01-01T00:00:00Z"
    stale = lines(write("old.json", old))["A.8.9"][0]
    check(row, stale["pass"] == 0 and stale["unknown"] > 0 and stale["stale"], f"an old result is no pass {stale}")
    both = lines(bad, good)["A.8.9"]
    check(row, len(both) == 2, "two results stand side by side")


def terraform():
    """A plan of the real program with the real AWS provider. No account is used."""
    row = "TERRAFORM"
    folder = os.path.dirname(write("terraform/main.tf", PLAN))
    tofu = lambda *args: sh("docker", "run", "--rm", "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{folder}:/w", "-w", "/w", "-e", "HOME=/tmp",
                            os.environ.get("TOFU_IMAGE", "ghcr.io/opentofu/opentofu:1.12.16"), *args)
    source = scan("--files", os.path.join(folder, "main.tf"))
    want = {("cloud-network-open-admin", "aws_security_group.bad"), ("aws-volume-encryption", "aws_ebs_volume.bad"), ("aws-key-rotation", "aws_kms_key.bad"),
            ("aws-policy-public", "aws_sns_topic_policy.later")}
    got = failed(source)
    check(row, got == want, f"findings of the source file: missing {sorted(want - got)}, too many {sorted(got - want)}")
    tofu("init", "-no-color")
    tofu("plan", "-no-color", "-out=plan.bin")
    plan = write("plan/plan.json", tofu("show", "-json", "plan.bin").stdout)
    report = scan("--files", plan)
    want = {("cloud-network-open-admin", "aws_security_group.bad"), ("aws-volume-encryption", "aws_ebs_volume.bad"),
            ("aws-key-rotation", "aws_kms_key.bad[0]"), ("aws-key-rotation", "aws_kms_key.bad[1]")}
    got = failed(report)
    check(row, got == want, f"findings of the plan: missing {sorted(want - got)}, too many {sorted(got - want)}")
    unknown = {(f["check"], f["resource"]) for f in report["findings"] if f["status"] == "unknown"}
    check(row, ("aws-policy-public", "aws_sns_topic_policy.later") in unknown, f"a policy that is only known later is unknown: {sorted(unknown)}")
    check(row, ("aws-volume-encryption", "aws_ebs_volume.account") in unknown, "a volume that follows the setting of the account is unknown")


if __name__ == "__main__":
    name = sys.argv[1]
    run_row(name.upper(), {"standards": standards, "cluster": cluster, "repeat": repeat, "docker": docker, "evidence": evidence, "terraform": terraform}[name])
