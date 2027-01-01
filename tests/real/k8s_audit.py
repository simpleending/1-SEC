"""1-SEC reads the audit log of a real Kubernetes API server (kind).

Usage: k8s_audit.py. It makes its own cluster with an audit policy, lets ordinary
work run, then does harmless versions of what an intruder does. Needs docker,
kind and kubectl, and the image alpine:3.24. Set-up as on
https://kind.sigs.k8s.io/docs/user/auditing/
"""
import base64
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from lib import Engine, check, kinds, run_row, sh, wait

ROW = "K8S-audit"
NAME = "onesec-audit"
LOG = "/var/log/kubernetes/kube-apiserver-audit.log"
POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "k8s-audit-policy.yaml")
CLUSTER = f"""kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
        audit-log-path: {LOG}
        audit-policy-file: /etc/kubernetes/policies/audit-policy.yaml
      extraVolumes:
      - name: audit-policies
        hostPath: /etc/kubernetes/policies
        mountPath: /etc/kubernetes/policies
        readOnly: true
        pathType: DirectoryOrCreate
      - name: audit-logs
        hostPath: /var/log/kubernetes
        mountPath: /var/log/kubernetes
        readOnly: false
        pathType: DirectoryOrCreate
  extraMounts:
  - hostPath: {POLICY}
    containerPath: /etc/kubernetes/policies/audit-policy.yaml
    readOnly: true
"""
LOUD = ("MEDIUM", "HIGH", "CRITICAL")


def pod(name, **spec):
    box = spec.pop("box", {})
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
            "spec": {"containers": [{"name": "c", "image": "alpine:3.24", "imagePullPolicy": "IfNotPresent",
                                     "command": ["sleep", "600"], **box}], **spec}}


def test():
    folder = tempfile.mkdtemp(prefix="onesec-audit-")
    config, kubeconfig, log = (os.path.join(folder, n) for n in ("kind.yaml", "kubeconfig", "audit.log"))
    with open(config, "w") as f:
        f.write(CLUSTER)
    open(log, "w").close()
    kubectl = lambda *args, **kw: sh("kubectl", "--kubeconfig", kubeconfig, *args, **kw)
    apply = lambda thing, *args, **kw: kubectl("apply", *args, "-f", "-", input=json.dumps(thing), **kw)
    engine = Engine({"cloud_posture": {}}, {"collectors": {"enabled": True, "sources": [{"type": "json", "log_path": log}]}})
    follow = None
    try:
        sh("kind", "create", "cluster", "--name", NAME, "--config", config, "--kubeconfig", kubeconfig, "--wait", "120s")
        sh("kind", "load", "docker-image", "alpine:3.24", "--name", NAME)
        with engine:
            with open(log, "ab") as out:
                follow = subprocess.Popen(["docker", "exec", f"{NAME}-control-plane", "tail", "-n", "+1", "-F", LOG], stdout=out, stderr=subprocess.DEVNULL)

            def lines():
                with open(log, "rb") as f:
                    return sum(1 for _ in f)

            def readers():
                return engine.get("/api/v1/status").get("file_readers") or {}

            def settle():
                """Wait until every line so far was read."""
                time.sleep(3)
                goal = lines()
                return wait(lambda: readers().get("lines", 0) >= goal, 60)

            def loud():
                # Making a cluster uses up the file watches of a small machine, which 1-SEC
                # says. That is right, and it is not about the cluster.
                return [a for a in engine.alerts() if a.get("severity") in LOUD and a["type"] != "file_integrity_coverage"]

            def expect(kind, severity, what, holds=""):
                found = lambda: [a for a in loud() if a["type"] == kind and a["severity"] == severity and holds in a["description"]]
                got = wait(found, 40)
                check(ROW, bool(got), f"{what}: " + (got[0]["description"][:200] if got else f"no {severity} {kind}; there are {kinds(loud())}"))

            check(ROW, settle(), f"read {readers().get('lines')} of {lines()} lines")
            found = loud()
            check(ROW, lines() > 200 and not found, f"{lines()} lines from making a cluster, alerts: {[(a['severity'], a['type'], a['description'][:200]) for a in found]}")

            # An ordinary day.
            secret = "pw-" + secrets.token_hex(12)
            for space in ("shop", "no-contents", "leaving"):
                kubectl("create", "namespace", space)
            kubectl("create", "secret", "generic", "db", "-n", "shop", f"--from-literal=password={secret}")
            web = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web"}, "spec": {
                "replicas": 1, "selector": {"matchLabels": {"app": "web"}},
                "template": {"metadata": {"labels": {"app": "web"}}, "spec": pod("x", box={"env": [{"name": "TOKEN", "value": secret}]})["spec"]}}}
            apply(web, "-n", "shop")
            kubectl("rollout", "status", "deploy/web", "-n", "shop", "--timeout=120s")
            kubectl("scale", "deploy/web", "-n", "shop", "--replicas=2")
            kubectl("exec", "-n", "shop", "deploy/web", "--", "true")
            kubectl("create", "role", "reader", "-n", "shop", "--verb=get,list", "--resource=pods")
            kubectl("create", "rolebinding", "reader", "-n", "shop", "--role=reader", "--user=ben")
            kubectl("get", "secrets", "-n", "shop")
            rule = lambda ingress: {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "deny"},
                                    "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": ingress}}
            for space in ("shop", "leaving"):
                apply(rule([]), "-n", space)
            kubectl("delete", "namespace", "leaving", "--wait=true", "--timeout=120s")
            apply(pod("trial", hostPID=True), "--dry-run=server")
            refused = kubectl("get", "secrets", "-A", "--as=eve", check_exit=False)
            check(ROW, refused.returncode != 0, "the cluster refused an account without rights")
            settle()
            found = loud()
            check(ROW, not found, f"alerts from ordinary work: {[(a['severity'], a['type'], a['description'][:200]) for a in found]}")

            # What an intruder does. No pod here touches its computer.
            apply(pod("root", box={"securityContext": {"privileged": True}}), "-n", "shop")
            expect("k8s_privileged_container", "MEDIUM", "privileged pod", "root")
            apply(pod("disk", volumes=[{"name": "h", "hostPath": {"path": "/"}}],
                      box={"volumeMounts": [{"name": "h", "mountPath": "/host", "readOnly": True}]}), "-n", "shop")
            expect("k8s_host_namespace", "MEDIUM", "pod with the computer's disk", "disk")
            kubectl("exec", "-n", "kube-system", f"etcd-{NAME}-control-plane", "--", "etcdctl", "version")
            expect("k8s_exec", "MEDIUM", "command in kube-system", "etcd")
            kubectl("delete", "networkpolicy", "deny", "-n", "shop")
            expect("k8s_netpol_deleted", "MEDIUM", "network policy deleted", "shop")
            kubectl("create", "rolebinding", "hidden", "-n", "no-contents", "--clusterrole=view", "--user=eve")
            expect("k8s_contents_unknown", "MEDIUM", "binding without contents", "no-contents")
            kubectl("create", "clusterrolebinding", "easy", "--clusterrole=cluster-admin", "--serviceaccount=default:default")
            expect("k8s_cluster_admin_binding", "HIGH", "administrator for every pod", "default/default")

            server = json.loads(kubectl("config", "view", "--raw", "-o", "json").stdout)["clusters"][0]["cluster"]
            trust = ssl.create_default_context(cadata=base64.b64decode(server["certificate-authority-data"]).decode())

            def ask(path, token=""):
                request = urllib.request.Request(server["server"] + path, headers={"Authorization": "Bearer " + token} if token else {})
                try:
                    with urllib.request.urlopen(request, context=trust, timeout=20) as answer:
                        return answer.status
                except urllib.error.HTTPError as error:
                    return error.code

            token = kubectl("create", "token", "default", "-n", "default").stdout.strip()
            check(ROW, ask("/api/v1/secrets", token) == 200, "a pod's account lists all secrets")
            expect("k8s_secrets_read", "HIGH", "all secrets, by the account of a pod", "default:default")
            before = ask("/api/v1/namespaces/shop/pods")
            settle()
            check(ROW, before == 403 and not [a for a in loud() if a["type"] == "k8s_anonymous_access"], f"a stranger got {before}, and that is no alert")
            kubectl("create", "clusterrolebinding", "open", "--clusterrole=view", "--group=system:unauthenticated")
            expect("k8s_open_to_everyone", "HIGH", "rights for strangers", "system:unauthenticated")
            after = wait(lambda: ask("/api/v1/namespaces/shop/pods") == 200, 20)
            check(ROW, after, "a stranger may now list pods")
            expect("k8s_anonymous_access", "HIGH", "stranger got an answer")

            sh("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(folder, "k"), "-out", os.path.join(folder, "csr"),
               "-subj", "/CN=system:kube-controller-manager")
            with open(os.path.join(folder, "csr"), "rb") as f:
                request = base64.b64encode(f.read()).decode()
            apply({"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest", "metadata": {"name": "x"},
                   "spec": {"request": request, "signerName": "kubernetes.io/kube-apiserver-client", "usages": ["client auth"]}})
            kubectl("certificate", "approve", "x")
            expect("k8s_system_certificate", "HIGH", "certificate with a name of the cluster", "system:kube-controller-manager")

            settle()
            status = readers()
            check(ROW, not status.get("records_left_out") and status.get("unconfirmed_lines") == 0,
                  f"{status.get('lines')} lines, {status.get('unconfirmed_lines')} not confirmed, {status.get('records_left_out', 0)} left out")
            stored = everything_in(engine.folder) + json.dumps(engine.alerts()).encode()
            # The first two prove that this search can see stored events and their raw records.
            check(ROW, holds(stored, "k8s_rbac_change") and holds(stored, "ResponseComplete") and not holds(stored, secret) and not holds(stored, token),
                  f"no password or token in {len(stored)} bytes that 1-SEC stored, its own log included")
            many = {}
            for a in loud():
                many[a["type"]] = many.get(a["type"], 0) + 1
            check(ROW, max(many.values()) <= 4, f"alerts per kind: {many}")
    finally:
        if follow:
            follow.terminate()
        sh("kind", "delete", "cluster", "--name", NAME, "--kubeconfig", kubeconfig, check_exit=False)


def everything_in(folder):
    """The contents of every file the engine wrote: events, alerts and its log."""
    found = b""
    for where, _, names in os.walk(folder):
        for name in names:
            with open(os.path.join(where, name), "rb") as f:
                found += f.read()
    return found


def holds(data, text):
    """Is text in data, as it is or inside base64, where it can start at three places?"""
    forms = [text.encode()]
    for shift in range(3):
        code = base64.b64encode(b"\0" * shift + text.encode())
        forms.append(code[4 if shift else 0:len(code) // 4 * 4 - 4])
    return any(form in data for form in forms)


run_row(ROW, test)
