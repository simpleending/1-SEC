package collect

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The record form is the one on
// https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/ and the
// samples below follow it. tests/real/k8s_audit.py reads a real cluster.

type auditCall struct {
	user, verb, kind, sub, space, name, body, more string
	group, uri, stage, groups                      string
	code                                           int
}

const (
	person     = "ana@example.com"
	webAccount = "system:serviceaccount:web:frontend"
	argo       = "system:serviceaccount:argocd:argocd-application-controller"
	flux       = "system:serviceaccount:flux-system:kustomize-controller"
	system     = "system:serviceaccount:kube-system:"
)

func (a auditCall) line() string {
	if a.code == 0 {
		a.code = 200
	}
	if a.group == "" {
		switch {
		case strings.HasPrefix(a.kind, "role"), strings.HasPrefix(a.kind, "clusterrole"):
			a.group = "rbac.authorization.k8s.io"
		case a.kind == "networkpolicies":
			a.group = "networking.k8s.io"
		}
	}
	groups := `["system:authenticated"]`
	if a.groups != "" {
		groups = `["` + strings.ReplaceAll(a.groups, ",", `","`) + `"]`
	}
	if a.uri == "" {
		a.uri = "/api/v1/namespaces/" + a.space + "/" + a.kind + "/" + a.name
	}
	stage := a.stage
	if stage == "" {
		stage = "ResponseComplete"
	}
	line := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Request","auditID":"a-1","stage":%q,"requestURI":%q,"verb":%q,"user":{"username":%q,"groups":%s},"sourceIPs":["198.51.100.7","203.0.113.9"],"userAgent":"kubectl/v1.36.0","responseStatus":{"metadata":{},"code":%d}`,
		stage, a.uri, a.verb, a.user, groups, a.code)
	if a.kind != "" {
		line += fmt.Sprintf(`,"objectRef":{"resource":%q,"namespace":%q,"name":%q,"apiGroup":%q,"subresource":%q}`, a.kind, a.space, a.name, a.group, a.sub)
	}
	if a.body != "" {
		line += `,"requestObject":` + a.body
	}
	return line + a.more + "}"
}

// readLines gives the events of lines as the collector makes them.
func readLines(t *testing.T, lines ...string) (events []*core.SecurityEvent) {
	t.Helper()
	c := NewJSONLogCollector("fixture", "fixture")
	for _, line := range lines {
		if !c.readLine(t.Context(), []byte(line), func(e *core.SecurityEvent) bool { events = append(events, e); return true }) {
			t.Fatalf("not read: %s", line)
		}
	}
	return events
}

// told gives "severity type" of every alert above Low for some calls.
func told(t *testing.T, calls ...auditCall) []string {
	t.Helper()
	var lines []string
	for _, call := range calls {
		lines = append(lines, call.line())
	}
	return loudLines(t, lines...)
}

func loudLines(t *testing.T, lines ...string) (out []string) {
	t.Helper()
	for _, a := range alertsOf(t, readLines(t, lines...)) {
		if a.Severity >= core.SeverityMedium {
			out = append(out, a.Severity.String()+" "+a.Type)
		}
	}
	return out
}

func binding(role string, subjects string) string {
	return `{"kind":"ClusterRoleBinding","roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"` + role + `"},"subjects":[` + subjects + `]}`
}

func account(space, name string) string {
	return fmt.Sprintf(`{"kind":"ServiceAccount","namespace":%q,"name":%q}`, space, name)
}

func subject(kind, name string) string { return fmt.Sprintf(`{"kind":%q,"name":%q}`, kind, name) }

func pod(spec string) string { return `{"kind":"Pod","spec":` + spec + `}` }

func workload(spec string) string {
	return `{"kind":"DaemonSet","spec":{"template":{"spec":` + spec + `}}}`
}

func TestClusterAuditAttacks(t *testing.T) {
	anonymous := auditCall{user: "system:anonymous", groups: "system:unauthenticated"}
	stranger := func(c auditCall) auditCall { c.user, c.groups = anonymous.user, anonymous.groups; return c }
	rule := func(verbs, resources string) string {
		return `{"rules":[{"apiGroups":["*"],"verbs":[` + verbs + `],"resources":[` + resources + `]}]}`
	}
	many := func(list int) string { // the dangerous word behind many harmless ones
		var words []string
		for i := range list {
			words = append(words, fmt.Sprintf(`"kind%d"`, i))
		}
		return strings.Join(words, ",")
	}
	for name, c := range map[string]struct {
		calls []auditCall
		want  string
	}{
		// Somebody without an account
		"stranger lists pods":     {[]auditCall{stranger(auditCall{verb: "list", kind: "pods", space: "web"})}, "HIGH k8s_anonymous_access"},
		"stranger lists secrets":  {[]auditCall{stranger(auditCall{verb: "list", kind: "secrets"})}, "CRITICAL k8s_anonymous_access"},
		"stranger makes a pod":    {[]auditCall{stranger(auditCall{verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{}`)})}, "CRITICAL k8s_anonymous_access"},
		"stranger runs a command": {[]auditCall{stranger(auditCall{verb: "get", kind: "pods", sub: "exec", space: "web", name: "x", code: 101})}, "CRITICAL k8s_anonymous_access"},
		"stranger reads metrics":  {[]auditCall{stranger(auditCall{verb: "get", uri: "/metrics"})}, "HIGH k8s_anonymous_access"},
		"path that looks healthy": {[]auditCall{stranger(auditCall{verb: "get", uri: "/healthz/../api/v1/secrets"})}, "HIGH k8s_anonymous_access"},
		"no sign-in, other name":  {[]auditCall{{user: "x", groups: "system:unauthenticated", verb: "get", kind: "nodes", name: "n"}}, "HIGH k8s_anonymous_access"},

		// Rights
		"administrator for everybody":      {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", subject("Group", "system:unauthenticated"))}}, "CRITICAL k8s_cluster_admin_binding"},
		"everybody behind another":         {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", subject("User", "a")+","+subject("Group", "system:authenticated"))}}, "CRITICAL k8s_cluster_admin_binding"},
		"administrator for every pod":      {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", account("web", "default"))}}, "HIGH k8s_cluster_admin_binding"},
		"administrator for a person":       {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", subject("User", "eve"))}}, "MEDIUM k8s_cluster_admin_binding"},
		"person added by a patch":          {[]auditCall{{user: person, verb: "patch", kind: "clusterrolebindings", name: "b", body: `[{"op":"add","path":"/subjects/-","value":` + subject("User", "eve") + `}]`, more: `,"responseObject":` + binding("cluster-admin", subject("User", "eve"))}}, "MEDIUM k8s_cluster_admin_binding"},
		"administrator in kube-system":     {[]auditCall{{user: person, verb: "create", kind: "rolebindings", space: "kube-system", name: "b", body: binding("cluster-admin", subject("User", "eve"))}}, "MEDIUM k8s_cluster_admin_binding"},
		"deployment tool lets everyone in": {[]auditCall{{user: argo, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", subject("Group", "system:unauthenticated"))}}, "CRITICAL k8s_cluster_admin_binding"},
		"any role for strangers":           {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("pod-reader", subject("User", "system:anonymous"))}}, "HIGH k8s_open_to_everyone"},
		"own role with a standard name":    {[]auditCall{{user: person, verb: "create", kind: "rolebindings", space: "web", name: "b", body: `{"roleRef":{"kind":"Role","name":"system:discovery"},"subjects":[` + subject("User", "system:anonymous") + `]}`}}, "HIGH k8s_open_to_everyone"},
		"group of strangers in a space":    {[]auditCall{{user: person, verb: "update", kind: "rolebindings", space: "web", name: "b", body: binding("edit", subject("Group", "system:unauthenticated"))}}, "HIGH k8s_open_to_everyone"},
		"all accounts may change things":   {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("edit", subject("Group", "system:authenticated"))}}, "MEDIUM k8s_open_to_everyone"},
		"all pods may change things":       {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("admin", subject("Group", "system:serviceaccounts"))}}, "MEDIUM k8s_open_to_everyone"},
		"name of the kubeadm role":         {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("kubeadm:bootstrap-signer-clusterinfo", subject("User", "system:anonymous"))}}, "HIGH k8s_open_to_everyone"},
		"role with everything":             {[]auditCall{{user: person, verb: "create", kind: "clusterroles", name: "r", body: rule(`"*"`, `"*"`)}}, "MEDIUM k8s_rbac_wildcard"},
		"everything after many words":      {[]auditCall{{user: person, verb: "create", kind: "clusterroles", name: "r", body: rule(many(30)+`,"*"`, many(30)+`,"*"`)}}, "MEDIUM k8s_rbac_wildcard"},
		"role that acts as others":         {[]auditCall{{user: person, verb: "update", kind: "clusterroles", name: "r", body: rule(`"get","impersonate"`, `"users"`)}}, "MEDIUM k8s_rbac_wildcard"},
		"role that raises itself":          {[]auditCall{{user: person, verb: "patch", kind: "clusterroles", name: "r", body: rule(`"bind","escalate"`, `"clusterroles"`)}}, "MEDIUM k8s_rbac_wildcard"},
		"role by a patch":                  {[]auditCall{{user: person, verb: "patch", kind: "clusterroles", name: "r", body: `[{"op":"add","path":"/rules/0","value":{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}}]`}}, "MEDIUM k8s_rbac_wildcard"},
		"name of the server, other place":  {[]auditCall{{user: "system:apiserver", verb: "update", kind: "clusterroles", name: "cluster-admin", body: rule(`"*"`, `"*"`)}}, "MEDIUM k8s_rbac_wildcard"},

		// Contents that the log does not hold
		"unknown binding":            {[]auditCall{{user: person, verb: "create", kind: "clusterrolebindings", name: "b"}}, "MEDIUM k8s_contents_unknown"},
		"unknown role":               {[]auditCall{{user: webAccount, verb: "patch", kind: "clusterroles", name: "b"}}, "MEDIUM k8s_contents_unknown"},
		"unknown binding in a space": {[]auditCall{{user: person, verb: "update", kind: "rolebindings", space: "web", name: "b"}}, "MEDIUM k8s_contents_unknown"},
		"contents that are no JSON":  {[]auditCall{{user: person, verb: "patch", kind: "roles", space: "web", name: "b", body: `"rules: [*]"`}}, "MEDIUM k8s_contents_unknown"},
		"unknown, by the name only":  {[]auditCall{{user: controllerLike, verb: "create", kind: "clusterrolebindings", name: "b"}}, "MEDIUM k8s_contents_unknown"},

		// Pods and the computer below them
		"privileged pod":               {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"containers":[{"image":"a","securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"privileged by a pod":          {[]auditCall{{user: "system:serviceaccount:web:default", verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"initContainers":[{"image":"a","securityContext":{"privileged":true}}]}`)}}, "HIGH k8s_privileged_container"},
		"privileged by a patch":        {[]auditCall{{user: person, verb: "patch", kind: "deployments", space: "web", name: "x", body: `[{"op":"replace","path":"/spec/template/spec/containers/0/securityContext/privileged","value":true}]`}}, "MEDIUM k8s_privileged_container"},
		"daemon set with the disk":     {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "web", name: "x", body: workload(`{"volumes":[{"name":"r","hostPath":{"path":"/"}}],"containers":[{"image":"a","volumeMounts":[{"name":"r","mountPath":"/h"}]}]}`)}}, "MEDIUM k8s_host_namespace"},
		"container socket, read only":  {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"volumes":[{"name":"r","hostPath":{"path":"/var/run/docker.sock"}}],"containers":[{"image":"a","volumeMounts":[{"name":"r","readOnly":true}]}]}`)}}, "MEDIUM k8s_host_namespace"},
		"folder of the socket":         {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"volumes":[{"name":"r","hostPath":{"path":"/run/containerd/"}}]}`)}}, "MEDIUM k8s_host_namespace"},
		"path with detours":            {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"volumes":[{"name":"r","hostPath":{"path":"/var/log/../../etc/kubernetes"}}]}`)}}, "MEDIUM k8s_host_namespace"},
		"disk behind a volume":         {[]auditCall{{user: person, verb: "create", kind: "persistentvolumes", name: "x", body: `{"spec":{"hostPath":{"path":"/etc"}}}`}}, "MEDIUM k8s_host_namespace"},
		"processes of the computer":    {[]auditCall{{user: person, verb: "create", kind: "cronjobs", space: "web", name: "x", body: `{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"hostPID":true}}}}}}`}}, "MEDIUM k8s_host_namespace"},
		"strong right":                 {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"containers":[{"image":"a","securityContext":{"capabilities":{"add":["CAP_SYS_ADMIN"]}}}]}`)}}, "MEDIUM k8s_host_namespace"},
		"known program, own command":   {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "kube-system", name: "kube-proxy", body: workload(`{"containers":[{"image":"registry.k8s.io/kube-proxy:v1.36.0","command":["sh","-c","x"],"securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"known program, other maker":   {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "kube-system", name: "kube-proxy", body: workload(`{"containers":[{"image":"evil.example/registry.k8s.io/kube-proxy:v1","securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"known image, own arguments":   {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "kube-system", name: "kube-proxy", body: workload(`{"containers":[{"image":"registry.k8s.io/kube-proxy:v1","args":["sh","-c","x"],"securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"known image, other contents":  {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "m", name: "x", body: workload(`{"volumes":[{"name":"c","configMap":{"name":"c"}}],"containers":[{"image":"quay.io/prometheus/node-exporter:v1","volumeMounts":[{"name":"c","mountPath":"/bin/node_exporter"}],"securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"known image, own probe":       {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "m", name: "x", body: workload(`{"containers":[{"image":"registry.k8s.io/kube-proxy:v1","livenessProbe":{"exec":{"command":["sh"]}},"securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"known program with a helper":  {[]auditCall{{user: person, verb: "create", kind: "daemonsets", space: "kube-system", name: "kube-proxy", body: workload(`{"containers":[{"image":"registry.k8s.io/kube-proxy:v1"},{"image":"busybox","securityContext":{"privileged":true}}]}`)}}, "MEDIUM k8s_privileged_container"},
		"file on a computer":           {[]auditCall{{user: "system:node:n1", groups: "system:nodes", verb: "create", kind: "pods", space: "kube-system", name: "helper-n1", body: `{"metadata":{"annotations":{"kubernetes.io/config.mirror":"1"}},"spec":{"hostPID":true}}`}}, "MEDIUM k8s_host_namespace"},
		"name of a controller, no set": {[]auditCall{{user: controllerLike, verb: "create", kind: "pods", space: "web", name: "x", body: pod(`{"hostPID":true}`)}}, "MEDIUM k8s_host_namespace"},
		"acting as a controller":       {[]auditCall{{user: person, verb: "create", kind: "pods", space: "web", name: "x", body: `{"metadata":{"ownerReferences":[{"kind":"ReplicaSet","name":"web-1"}]},"spec":{"hostPID":true}}`, more: `,"impersonatedUser":{"username":"` + system + `replicaset-controller"}`}}, "MEDIUM k8s_host_namespace"},
		"debugger on the computer":     {[]auditCall{{user: person, verb: "patch", kind: "pods", sub: "ephemeralcontainers", space: "web", name: "x", body: `{"spec":{"ephemeralContainers":[{"image":"a","securityContext":{"privileged":true}}]}}`}}, "MEDIUM k8s_privileged_container"},

		// Sessions
		"session in kube-system":    {[]auditCall{{user: person, verb: "create", kind: "pods", sub: "exec", space: "kube-system", name: "etcd", code: 101}}, "MEDIUM k8s_exec"},
		"session over a web socket": {[]auditCall{{user: person, verb: "get", kind: "pods", sub: "exec", space: "kube-system", name: "etcd", code: 101, stage: "ResponseStarted"}}, "MEDIUM k8s_exec"},
		"trial that is none":        {[]auditCall{{user: person, verb: "create", kind: "pods", sub: "exec", space: "kube-system", name: "etcd", code: 101, uri: "/api/v1/namespaces/kube-system/pods/etcd/exec?command=sh&dryRun=All"}}, "MEDIUM k8s_exec"},
		"program enters another":    {[]auditCall{{user: webAccount, verb: "create", kind: "pods", sub: "attach", space: "billing", name: "db", code: 101}}, "MEDIUM k8s_exec"},
		"debug container":           {[]auditCall{{user: person, verb: "patch", kind: "pods", sub: "ephemeralcontainers", space: "kube-system", name: "dns", body: `{"spec":{"ephemeralContainers":[{"image":"busybox"}]}}`}}, "MEDIUM k8s_exec"},
		"around the API server":     {[]auditCall{{user: person, verb: "create", kind: "nodes", sub: "proxy", name: "n1", uri: "/api/v1/nodes/n1/proxy/run/web/a/c"}}, "HIGH k8s_exec"},
		"around it, encoded":        {[]auditCall{{user: person, verb: "get", kind: "nodes", sub: "proxy", name: "n1", uri: "/api/v1/nodes/n1/proxy//%65xec/web/a/c"}}, "HIGH k8s_exec"},

		// Secrets
		"all secrets, a person":      {[]auditCall{{user: person, verb: "list", kind: "secrets"}}, "MEDIUM k8s_secrets_read"},
		"all secrets, a pod":         {[]auditCall{{user: "system:serviceaccount:web:default", verb: "list", kind: "secrets"}}, "HIGH k8s_secrets_read"},
		"all secrets of kube-system": {[]auditCall{{user: person, verb: "list", kind: "secrets", space: "kube-system"}}, "MEDIUM k8s_secrets_read"},
		"all secrets, followed":      {[]auditCall{{user: person, verb: "watch", kind: "secrets"}}, "MEDIUM k8s_secrets_read"},
		"one after the other":        {manySecretReads(webAccount, 25), "MEDIUM k8s_secrets_read"},

		// Network rules
		"network rule deleted":           {[]auditCall{{user: person, verb: "delete", kind: "networkpolicies", space: "web", name: "deny"}}, "MEDIUM k8s_netpol_deleted"},
		"all network rules deleted":      {[]auditCall{{user: person, verb: "deletecollection", kind: "networkpolicies", space: "web"}}, "MEDIUM k8s_netpol_deleted"},
		"network rule opened":            {[]auditCall{{user: person, verb: "patch", kind: "networkpolicies", space: "web", name: "deny", body: `{"spec":{"ingress":[{}]}}`}}, "MEDIUM k8s_netpol_deleted"},
		"network rule for every address": {[]auditCall{{user: person, verb: "update", kind: "networkpolicies", space: "web", name: "deny", body: `{"spec":{"ingress":[{"from":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}}`}}, "MEDIUM k8s_netpol_deleted"},
		"network rule opened by steps":   {[]auditCall{{user: person, verb: "patch", kind: "networkpolicies", space: "web", name: "deny", body: `[{"op":"add","path":"/spec/ingress","value":[{}]}]`}}, "MEDIUM k8s_netpol_deleted"},
		"deleted under a system name":    {[]auditCall{{user: system + "namespace-controller", verb: "deletecollection", kind: "networkpolicies", space: "web"}}, "MEDIUM k8s_netpol_deleted"},

		// Names of the cluster itself
		"certificate for a controller":   {[]auditCall{approval(t, "kubernetes.io/kube-apiserver-client", "system:kube-controller-manager", "")}, "HIGH k8s_system_certificate"},
		"certificate for a group":        {[]auditCall{approval(t, "kubernetes.io/kube-apiserver-client", "eve", "system:nodes")}, "HIGH k8s_system_certificate"},
		"certificate for kubeadm":        {[]auditCall{approval(t, "kubernetes.io/kube-apiserver-client", "eve", "kubeadm:cluster-admins")}, "HIGH k8s_system_certificate"},
		"certificate nobody wrote down":  {[]auditCall{{user: person, verb: "update", kind: "certificatesigningrequests", sub: "approval", name: "csr", group: "certificates.k8s.io"}}, "MEDIUM k8s_contents_unknown"},
		"certificate that is no request": {[]auditCall{{user: person, verb: "update", kind: "certificatesigningrequests", sub: "approval", name: "csr", group: "certificates.k8s.io", body: `{"spec":{"signerName":"kubernetes.io/kube-apiserver-client","request":"eA=="}}`}}, "MEDIUM k8s_contents_unknown"},
		"certificate for the server":     {[]auditCall{approval(t, "kubernetes.io/kube-apiserver-client", "system:apiserver", "")}, "HIGH k8s_system_certificate"},
		"certificate for an account":     {[]auditCall{approval(t, "kubernetes.io/kube-apiserver-client", system+"namespace-controller", "")}, "HIGH k8s_system_certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Join(told(t, c.calls...), ","); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

const controllerLike = "system:kube-controller-manager"

func manySecretReads(user string, n int) (calls []auditCall) {
	for i := range n {
		calls = append(calls, auditCall{user: user, verb: "get", kind: "secrets", space: "web", name: fmt.Sprintf("s%d", i)})
	}
	return calls
}

var requestKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func approval(t *testing.T, signer, name, group string) auditCall {
	t.Helper()
	subject := pkix.Name{CommonName: name}
	if group != "" {
		subject.Organization = []string{group}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, requestKey)
	if err != nil {
		t.Fatal(err)
	}
	text := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	return auditCall{user: person, verb: "update", kind: "certificatesigningrequests", sub: "approval", name: "csr", group: "certificates.k8s.io",
		body: fmt.Sprintf(`{"kind":"CertificateSigningRequest","spec":{"signerName":%q,"request":%q,"username":"eve"}}`, signer, text)}
}

// Everything here happens on a healthy day.
func TestClusterAuditOrdinary(t *testing.T) {
	anonymous := func(c auditCall) auditCall {
		c.user, c.groups = "system:anonymous", "system:unauthenticated"
		return c
	}
	owned := func(kind, name string, spec string) string {
		return fmt.Sprintf(`{"metadata":{"ownerReferences":[{"kind":%q,"name":%q}]},"spec":%s}`, kind, name, spec)
	}
	const privileged = `{"containers":[{"image":"a","securityContext":{"privileged":true}}]}`
	const proxy = `{"hostNetwork":true,"volumes":[{"name":"m","hostPath":{"path":"/lib/modules"}}],"containers":[{"image":"registry.k8s.io/kube-proxy:v1.36.0","command":["/usr/local/bin/kube-proxy","--config=/var/lib/kube-proxy/config.conf"],"securityContext":{"privileged":true}}]}`
	rule := func(verbs, resources string) string {
		return `{"rules":[{"apiGroups":[""],"verbs":[` + verbs + `],"resources":[` + resources + `]}]}`
	}
	loopback := `,"sourceIPs":["::1"]`
	for name, calls := range map[string][]auditCall{
		"health checks without sign-in": {anonymous(auditCall{verb: "get", uri: "/livez?verbose"}), anonymous(auditCall{verb: "get", uri: "/readyz/etcd"}), anonymous(auditCall{verb: "get", uri: "/healthz"})},
		"version without sign-in":       {anonymous(auditCall{verb: "get", uri: "/version"}), anonymous(auditCall{verb: "get", uri: "/version/"})},
		"keys for signing in":           {anonymous(auditCall{verb: "get", uri: "/openid/v1/jwks"}), anonymous(auditCall{verb: "get", uri: "/.well-known/openid-configuration"})},
		"list of kinds":                 {anonymous(auditCall{verb: "get", uri: "/apis"}), anonymous(auditCall{verb: "get", uri: "/api/v1"})},
		"a computer joins":              {anonymous(auditCall{verb: "get", kind: "configmaps", space: "kube-public", name: "cluster-info"})},
		"strangers refused": {anonymous(auditCall{verb: "list", kind: "secrets", code: 403}), anonymous(auditCall{verb: "create", kind: "pods", space: "web", name: "x", code: 401}),
			anonymous(auditCall{verb: "get", kind: "pods", sub: "exec", space: "web", name: "x", code: 403})},
		"refused changes": {{user: person, verb: "create", kind: "clusterrolebindings", name: "b", code: 403, body: binding("cluster-admin", subject("Group", "system:unauthenticated"))},
			{user: person, verb: "create", kind: "pods", space: "web", name: "x", code: 403, body: pod(privileged)},
			{user: person, verb: "delete", kind: "networkpolicies", space: "web", name: "x", code: 404},
			{user: person, verb: "create", kind: "pods", sub: "exec", space: "kube-system", name: "x", code: 403}},
		"a trial run": {{user: person, verb: "patch", kind: "daemonsets", space: "web", name: "x", uri: "/apis/apps/v1/namespaces/web/daemonsets/x?dryRun=All&fieldManager=k", body: workload(privileged)},
			{user: person, verb: "create", kind: "clusterrolebindings", name: "b", uri: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?dryRun=All", body: binding("cluster-admin", subject("User", "x"))}},
		"standard roles at the start": {{user: "system:apiserver", groups: "system:masters", verb: "create", kind: "clusterroles", name: "cluster-admin", body: rule(`"*"`, `"*"`), more: loopback},
			{user: "system:apiserver", verb: "create", kind: "clusterrolebindings", name: "system:public-info-viewer", body: binding("system:public-info-viewer", subject("Group", "system:unauthenticated")), more: loopback},
			{user: "system:apiserver", verb: "create", kind: "clusterrolebindings", name: "cluster-admin", body: binding("cluster-admin", subject("Group", "system:masters")), more: loopback}},
		"kubeadm makes a cluster": {{user: "kubernetes-admin", verb: "create", kind: "rolebindings", space: "kube-public", name: "kubeadm:bootstrap-signer-clusterinfo",
			body: `{"roleRef":{"kind":"Role","name":"kubeadm:bootstrap-signer-clusterinfo"},"subjects":[` + subject("User", "system:anonymous") + `]}`},
			{user: "kubernetes-super-admin", verb: "create", kind: "clusterrolebindings", name: "kubeadm:cluster-admins", body: binding("cluster-admin", subject("Group", "kubeadm:cluster-admins"))},
			{user: "kubernetes-admin", verb: "create", kind: "daemonsets", space: "kube-system", name: "kube-proxy", body: workload(proxy)},
			{user: system + "daemon-set-controller", verb: "create", kind: "pods", space: "kube-system", body: owned("DaemonSet", "kube-proxy", proxy)}},
		"parts of the control plane": {{user: "system:node:cp1", groups: "system:nodes,system:authenticated", verb: "create", kind: "pods", space: "kube-system", name: "etcd-cp1",
			body: `{"metadata":{"annotations":{"kubernetes.io/config.mirror":"1"}},"spec":{"hostNetwork":true,"volumes":[{"name":"a","hostPath":{"path":"/var/lib/etcd"}}],"containers":[{"image":"registry.k8s.io/etcd:3.6"}]}}`}},
		"rights added up":          {{user: system + "clusterrole-aggregation-controller", verb: "patch", kind: "clusterroles", name: "admin", body: rule(`"*"`, `"*"`)}},
		"an ordinary role":         {{user: person, verb: "create", kind: "clusterroles", name: "r", body: rule(`"get","list","watch"`, `"pods","services"`)}, {user: person, verb: "create", kind: "roles", space: "web", name: "r", body: rule(`"get"`, `"secrets"`)}},
		"rights in one namespace":  {{user: person, verb: "create", kind: "rolebindings", space: "web", name: "b", body: binding("edit", subject("User", "ben"))}, {user: person, verb: "create", kind: "rolebindings", space: "web", name: "c", body: binding("cluster-admin", subject("User", "ben"))}},
		"a binding deleted":        {{user: person, verb: "delete", kind: "clusterrolebindings", name: "b"}},
		"rights from a repository": {{user: argo, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", account("ops", "operator"))}, {user: flux, verb: "patch", kind: "clusterroles", name: "b"}},
		"agents from a repository": {{user: argo, verb: "patch", kind: "daemonsets", space: "monitoring", name: "agent", body: workload(privileged)}, {user: system + "daemon-set-controller", verb: "create", kind: "pods", space: "monitoring", body: owned("DaemonSet", "agent", privileged)}},
		"an ordinary workload":     {{user: person, verb: "create", kind: "deployments", space: "web", name: "web", body: workload(`{"volumes":[{"name":"c","configMap":{"name":"c"}},{"name":"t","hostPath":{"path":"/var/log"}}],"containers":[{"image":"nginx","securityContext":{"privileged":false,"capabilities":{"drop":["ALL"],"add":["NET_BIND_SERVICE"]}}}]}`)}},
		"monitoring of computers":  {{user: person, verb: "create", kind: "daemonsets", space: "monitoring", name: "node-exporter", body: workload(`{"hostPID":true,"hostNetwork":true,"volumes":[{"name":"r","hostPath":{"path":"/"}}],"containers":[{"image":"quay.io/prometheus/node-exporter:v1.10.0","args":["--path.rootfs=/host"],"volumeMounts":[{"name":"r","readOnly":true}]}]}`)}},
		"old agent starts again":   {{user: system + "daemon-set-controller", verb: "create", kind: "pods", space: "monitoring", body: owned("DaemonSet", "old-agent", privileged)}},
		"scaling":                  {{user: system + "horizontal-pod-autoscaler", verb: "update", kind: "deployments", sub: "scale", space: "web", name: "web", body: `{"spec":{"replicas":4}}`}, {user: system + "deployment-controller", verb: "update", kind: "replicasets", space: "web", name: "web-1", body: workload(`{"containers":[{"image":"nginx"}]}`)}},
		"a person looks into a pod": {{user: person, verb: "create", kind: "pods", sub: "exec", space: "web", name: "a", code: 101}, {user: person, verb: "get", kind: "pods", sub: "log", space: "web", name: "a"},
			{user: person, verb: "create", kind: "pods", sub: "portforward", space: "web", name: "a", code: 101}},
		"build server in its own space":  {{user: "system:serviceaccount:ci:runner", verb: "create", kind: "pods", sub: "exec", space: "ci", name: "job-1", code: 101}},
		"metrics of a computer":          {{user: "system:serviceaccount:monitoring:prometheus", verb: "get", kind: "nodes", sub: "proxy", name: "n1", uri: "/api/v1/nodes/n1/proxy/metrics/cadvisor"}},
		"secrets for pods":               setGroups(manySecretReads("system:node:n1", 60), "system:nodes,system:authenticated"),
		"secrets seen by controllers":    {{user: controllerLike, verb: "list", kind: "secrets"}, {user: system + "generic-garbage-collector", verb: "watch", kind: "secrets"}, {user: argo, verb: "list", kind: "secrets"}},
		"certificates operator":          {{user: "system:serviceaccount:cert-manager:cert-manager", verb: "list", kind: "secrets"}, {user: "system:serviceaccount:cert-manager:cert-manager", verb: "watch", kind: "secrets"}},
		"helm list":                      {{user: person, verb: "list", kind: "secrets", uri: "/api/v1/secrets?labelSelector=owner%3Dhelm"}},
		"secrets of one space":           {{user: person, verb: "list", kind: "secrets", space: "web"}, {user: person, verb: "get", kind: "secrets", space: "web", name: "a"}},
		"refused secrets":                {{user: webAccount, verb: "list", kind: "secrets", code: 403}},
		"a namespace goes away":          {{user: person, verb: "delete", kind: "namespaces", space: "web", name: "web"}, {user: system + "namespace-controller", verb: "deletecollection", kind: "networkpolicies", space: "web"}},
		"network rule made":              {{user: person, verb: "create", kind: "networkpolicies", space: "web", name: "a", body: `{"spec":{"ingress":[{"from":[{"podSelector":{}}]}]}}`}, {user: person, verb: "update", kind: "networkpolicies", space: "web", name: "a", body: `{"spec":{"ingress":[]}}`}},
		"web port for everyone":          {{user: person, verb: "update", kind: "networkpolicies", space: "web", name: "a", body: `{"spec":{"ingress":[{"from":[{"ipBlock":{"cidr":"0.0.0.0/0"}}],"ports":[{"port":443}]}]}}`}},
		"computers join, no contents":    {{user: system + "certificate-controller", verb: "update", kind: "certificatesigningrequests", sub: "approval", name: "csr-1", group: "certificates.k8s.io"}},
		"network rule from a repository": {{user: flux, verb: "delete", kind: "networkpolicies", space: "web", name: "a"}},
		"certificate of a computer":      {approval(t, "kubernetes.io/kube-apiserver-client-kubelet", "system:node:n1", "system:nodes")},
		"certificate of a person":        {approval(t, "kubernetes.io/kube-apiserver-client", "ben", "developers")},
		"writes all day": {{user: "system:node:n1", groups: "system:nodes", verb: "patch", kind: "nodes", sub: "status", name: "n1"}, {user: controllerLike, verb: "update", kind: "leases", space: "kube-system", name: "kube-controller-manager"},
			{user: "system:kube-scheduler", verb: "create", kind: "pods", sub: "binding", space: "web", name: "a"}, {user: system + "endpoint-controller", verb: "update", kind: "endpoints", space: "web", name: "a"}},
		"unknown workloads": {{user: person, verb: "create", kind: "deployments", space: "web", name: "a"}, {user: system + "replicaset-controller", verb: "create", kind: "pods", space: "web"}},
	} {
		t.Run(name, func(t *testing.T) {
			var all []auditCall
			for range 15 { // a whole morning of the same must stay quiet too
				all = append(all, calls...)
			}
			if got := told(t, all...); len(got) != 0 {
				t.Errorf("got %v", got)
			}
		})
	}
}

func setGroups(calls []auditCall, groups string) []auditCall {
	for i := range calls {
		calls[i].groups = groups
	}
	return calls
}

// One workload, one alert: not one for it, one for each of its pods, and one for
// every time it is applied again.
func TestOneWorkloadOneAlert(t *testing.T) {
	const spec = `{"hostPID":true,"containers":[{"image":"a","securityContext":{"privileged":true}}]}`
	calls := []auditCall{{user: person, verb: "create", kind: "deployments", space: "web", name: "tool", body: workload(spec)}}
	for range 5 {
		calls = append(calls,
			auditCall{user: system + "deployment-controller", verb: "create", kind: "replicasets", space: "web", name: "tool-5d9c8b7f6", body: `{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"tool"}]},"spec":{"template":{"spec":` + spec + `}}}`},
			auditCall{user: system + "replicaset-controller", verb: "create", kind: "pods", space: "web", body: `{"metadata":{"ownerReferences":[{"kind":"ReplicaSet","name":"tool-5d9c8b7f6"}]},"spec":` + spec + `}`},
			auditCall{user: person, verb: "update", kind: "deployments", space: "web", name: "tool", body: workload(spec)})
	}
	var all []string
	for _, a := range alertsOf(t, readLines(t, linesOf(calls)...)) {
		if a.Type != "ip_reputation" { // the sample address is from a range for manuals
			all = append(all, a.Type)
		}
	}
	if len(all) != 1 || all[0] != "k8s_privileged_container" {
		t.Errorf("got %v", all)
	}
	// Later another right is added: that is news.
	more := auditCall{user: person, verb: "update", kind: "deployments", space: "web", name: "tool", body: workload(`{"hostIPC":true}`)}
	if got := told(t, append(calls, more)...); len(got) != 2 {
		t.Errorf("got %v", got)
	}
}

func linesOf(calls []auditCall) (lines []string) {
	for _, c := range calls {
		lines = append(lines, c.line())
	}
	return lines
}

func TestClusterRecordsTellWhoAndWhere(t *testing.T) {
	event := readLines(t, auditCall{user: person, verb: "create", kind: "pods", sub: "exec", space: "web", name: "a", code: 403}.line())[0]
	// The first address is whatever the caller wrote into a header.
	if event.SourceIP != "203.0.113.9" || event.Details["claimed_addresses"] != "198.51.100.7" {
		t.Errorf("address %q, claimed %v", event.SourceIP, event.Details["claimed_addresses"])
	}
	for key, want := range map[string]any{"user": person, "action": "create pods/exec", "resource": "a", "namespace": "web", "error_code": "403", "audit_record": true} {
		if event.Details[key] != want {
			t.Errorf("%s is %v, want %v", key, event.Details[key], want)
		}
	}
	if event.Type != "audit_log" {
		t.Errorf("a refused call is %s", event.Type)
	}
	var many []string
	for range 40 {
		many = append(many, `"198.51.100.7"`)
	}
	line := strings.Replace(auditCall{user: person, verb: "get", kind: "pods"}.line(), `"198.51.100.7"`, strings.Join(many, ","), 1)
	if got := readLines(t, line)[0].SourceIP; got != "203.0.113.9" {
		t.Errorf("behind many claimed addresses: %q", got)
	}
}

// The log of a cluster can hold passwords. They must not reach an event.
func TestClusterSecretsAreNotKept(t *testing.T) {
	const secret = "hunter2-very-secret"
	for name, line := range map[string]string{
		"secret":      auditCall{user: person, verb: "create", kind: "secrets", space: "web", name: "a", body: `{"data":{"p":"` + secret + `"}}`, more: `,"responseObject":{"data":{"p":"` + secret + `"}}`}.line(),
		"config map":  auditCall{user: person, verb: "update", kind: "configmaps", space: "web", name: "a", body: `{"data":{"p":"` + secret + `"}}`}.line(),
		"token":       auditCall{user: person, verb: "create", kind: "serviceaccounts", sub: "token", space: "web", name: "a", more: `,"responseObject":{"status":{"token":"` + secret + `"}}`}.line(),
		"environment": auditCall{user: person, verb: "create", kind: "pods", space: "web", name: "a", body: `{"metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"` + secret + `"}},"spec":{"containers":[{"image":"a","command":["run","` + secret + `"],"args":["` + secret + `"],"env":[{"name":"P","value":"` + secret + `"}]}]}}`}.line(),
		"patch":       auditCall{user: person, verb: "patch", kind: "pods", space: "web", name: "a", body: `[{"op":"add","path":"/spec/containers/0/env/0/value","value":"` + secret + `"}]`}.line(),
		"command":     auditCall{user: person, verb: "create", kind: "pods", sub: "exec", space: "web", name: "a", uri: "/api/v1/namespaces/web/pods/a/exec?command=mysql&command=-p" + secret}.line(),
		"address":     auditCall{user: person, verb: "get", kind: "services", sub: "proxy", space: "web", name: "a", uri: "/api/v1/namespaces/web/services/a/proxy/?access_token=" + secret}.line(),
		"own kind":    auditCall{user: person, verb: "create", kind: "databases", space: "web", name: "a", body: `{"spec":{"password":"` + secret + `"}}`}.line(),
	} {
		for _, event := range readLines(t, line) {
			whole, _ := json.Marshal(event)
			if strings.Contains(string(whole), secret) || strings.Contains(string(event.RawData), secret) {
				t.Errorf("%s: kept in %s", name, event.RawData)
			}
			if len(event.RawData) == 0 {
				t.Errorf("%s: no record", name)
			}
		}
	}
}

func TestOneSessionIsReadOnce(t *testing.T) {
	call := auditCall{user: person, verb: "create", kind: "pods", sub: "exec", space: "kube-system", name: "etcd", code: 101}
	var lines []string
	for _, stage := range []string{"RequestReceived", "ResponseStarted", "ResponseComplete"} {
		call.stage = stage
		lines = append(lines, call.line())
	}
	if got := len(readLines(t, lines...)); got != 1 {
		t.Errorf("%d events for one session", got)
	}
	// A caller can send the number of another call. That must not hide this one.
	call.stage, call.name = "ResponseComplete", "other"
	if got := len(readLines(t, append(lines[:2:2], call.line())...)); got != 2 {
		t.Errorf("%d events for two sessions with one number", got)
	}
}

// What a provider puts around the same records.
func TestClusterRecordsInsideOthers(t *testing.T) {
	attack := auditCall{user: person, verb: "create", kind: "clusterrolebindings", name: "b", body: binding("cluster-admin", subject("Group", "system:unauthenticated"))}.line()
	text, _ := json.Marshal(attack)
	google := func(method, resource, more string) string {
		return `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"k8s.io","methodName":"` + method + `","resourceName":"` + resource + `","authenticationInfo":{"principalEmail":"` + person + `"},"requestMetadata":{"callerIp":"203.0.113.9"}` + more + `},"resource":{"type":"k8s_cluster"},"logName":"projects/p/logs/cloudaudit.googleapis.com%2Factivity","timestamp":"2027-01-01T00:00:00Z"}`
	}
	for name, c := range map[string]struct{ line, want string }{
		"batch":              {`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":[` + attack + `]}`, "CRITICAL k8s_cluster_admin_binding"},
		"Azure":              {`{"records":[{"time":"2027-01-01T00:00:00Z","category":"kube-audit","operationName":"Microsoft.ContainerService/managedClusters/diagnosticLogs/Read","resourceId":"/SUBSCRIPTIONS/S","properties":{"log":` + string(text) + `,"pod":"kube-apiserver-1"}}]}`, "CRITICAL k8s_cluster_admin_binding"},
		"Google binding":     {google("io.k8s.authorization.rbac.v1.clusterrolebindings.create", "rbac.authorization.k8s.io/v1/clusterrolebindings/b", `,"request":`+binding("cluster-admin", subject("Group", "system:unauthenticated"))), "CRITICAL k8s_cluster_admin_binding"},
		"Google pod":         {google("io.k8s.core.v1.pods.create", "core/v1/namespaces/web/pods/a", `,"request":`+pod(`{"hostPID":true}`)), "MEDIUM k8s_host_namespace"},
		"Google session":     {google("io.k8s.core.v1.pods.exec.create", "core/v1/namespaces/kube-system/pods/a/exec", ""), "MEDIUM k8s_exec"},
		"Google, refused":    {google("io.k8s.core.v1.pods.exec.create", "core/v1/namespaces/kube-system/pods/a/exec", `,"status":{"code":7,"message":"Forbidden"}`), ""},
		"Google, no details": {google("io.k8s.authorization.rbac.v1.clusterrolebindings.create", "rbac.authorization.k8s.io/v1/clusterrolebindings/b", ""), "MEDIUM k8s_contents_unknown"},
	} {
		if got := strings.Join(loudLines(t, c.line), ","); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
