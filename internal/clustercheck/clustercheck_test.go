package clustercheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/filecheck"
)

const testToken = "test-token-only-for-this-test"

const goodContainer = `{"name":"c","image":"a:1","resources":{"limits":{"memory":"1Gi"}},"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"runAsNonRoot":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}}`

var (
	badContainer = strings.Replace(goodContainer, `"allowPrivilegeEscalation":false`, `"privileged":true`, 1)
	good         = `{"serviceAccountName":"own","containers":[` + goodContainer + `]}`
	bad          = `{"serviceAccountName":"own","containers":[` + badContainer + `]}`
)

func item(namespace, name, uid, owner, rest string) string {
	owners := ""
	if owner != "" {
		owners = fmt.Sprintf(`,"ownerReferences":[{"uid":%q,"controller":true}]`, owner)
	}
	return fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q,"uid":%q%s,"managedFields":[{"x":1}]}%s}`, namespace, name, uid, owners, rest)
}

func template(spec string) string { return `,"spec":{"template":{"spec":` + spec + `}}` }

// fake is a cluster with these items for each path. It fails the test when
// something else than an allowed GET call comes.
type fake struct {
	*httptest.Server
	t     *testing.T
	items map[string][]string
	code  map[string]int
	size  int // items on a page
	mu    sync.Mutex
	paths []string
}

func newFake(t *testing.T, items map[string][]string) *fake {
	f := &fake{t: t, items: items, code: map[string]int{}, size: 2}
	f.Server = httptest.NewTLSServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	code := f.code[r.URL.Path]
	f.mu.Unlock()
	kind := "APIGroup"
	known := r.URL.Path == groupsPath
	for _, l := range lists {
		if l.path == r.URL.Path {
			kind, known = l.kind, true
		}
	}
	if !known || r.Method != http.MethodGet || r.Body != http.NoBody {
		f.t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		code = 401
	}
	if code != 0 {
		w.Header().Set("Location", "https://127.0.0.1:1/")
		w.WriteHeader(code)
		_, _ = w.Write([]byte("text of the server"))
		return
	}
	if kind == "APIGroup" {
		_, _ = fmt.Fprintf(w, `{"kind":"APIGroupList","groups":[%s]}`, strings.Join(f.items[groupsPath], ","))
		return
	}
	all, start := f.items[r.URL.Path], 0
	_, _ = fmt.Sscan(r.URL.Query().Get("continue"), &start)
	end, next := min(start+f.size, len(all)), ""
	if end < len(all) {
		next = fmt.Sprint(end)
	}
	_, _ = fmt.Fprintf(w, `{"kind":"%sList","metadata":{"continue":%q},"items":[%s]}`, kind, next, strings.Join(all[start:end], ","))
}

func (f *fake) ca() string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}))
}

func config(t *testing.T, cluster, user string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config")
	text := fmt.Sprintf("current-context: a\ncontexts: [{name: a, context: {cluster: c, user: u}}]\nclusters: [{name: c, cluster: {%s}}]\nusers: [{name: u, user: {%s}}]\n", cluster, user)
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func (f *fake) run() *filecheck.Report {
	f.t.Helper()
	file := config(f.t, "server: "+f.URL+", certificate-authority-data: "+f.ca(), "token: "+testToken)
	r, name, err := Run(context.Background(), Options{Kubeconfig: file})
	if err != nil || name != "a" {
		f.t.Fatal(name, err)
	}
	return r
}

func found(r *filecheck.Report, status, check, resource string) (n int) {
	for _, f := range r.Findings {
		if f.Status == status && f.Check == check && strings.Contains(f.Resource, resource) {
			n++
		}
	}
	return n
}

func TestCluster(t *testing.T) {
	label := `,"rules":[{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]`
	f := newFake(t, map[string][]string{
		"/api/v1/namespaces": {item("", "shop", "n1", "", ""), item("", "empty", "n2", "", ""), item("", "kube-system", "n3", "", "")},
		"/apis/apps/v1/deployments": {
			item("shop", "web", "d1", "", template(good)), item("shop", "bad", "d2", "", template(bad)), item("kube-system", "dns", "d3", "", template(bad))},
		"/apis/apps/v1/replicasets": {
			item("shop", "web-1", "r1", "d1", template(good)), item("shop", "web-old", "r0", "d1", template(bad)), item("shop", "bad-1", "r2", "d2", template(bad)),
			item("shop", "alone", "r3", "gone", template(bad))},
		"/api/v1/pods": {
			item("shop", "web-1-a", "p1", "r1", `,"spec":`+good+`,"status":{"phase":"Running"}`),
			item("shop", "web-1-disguised", "p2", "r1", `,"spec":`+bad),
			item("shop", "bad-1-a", "p3", "r2", `,"spec":`+bad),
			item("shop", "done", "p4", "", `,"spec":`+bad+`,"status":{"phase":"Succeeded"}`),
			item("shop", "alone-a", "p5", "r3", `,"spec":`+bad)},
		"/apis/rbac.authorization.k8s.io/v1/clusterroles": {
			`{"metadata":{"name":"cluster-admin","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}}` + label + `}`,
			`{"metadata":{"name":"system:own","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}}` + label + `}`,
			`{"metadata":{"name":"system:reader","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"rules":[{"verbs":["get"],"resources":["secrets"],"apiGroups":[""]}]}`,
			`{"metadata":{"name":"system:controller:x","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"rules":[{"verbs":["get"],"resources":["secrets"],"apiGroups":[""]}]}`},
		"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": {
			`{"metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"system:reader"},"subjects":[{"kind":"User","name":"system:serviceaccount:shop:x"}]}`,
			`{"metadata":{"name":"c"},"roleRef":{"kind":"ClusterRole","name":"system:controller:x"},"subjects":[{"kind":"ServiceAccount","namespace":"kube-system","name":"x"}]}`,
			`{"metadata":{"name":"system:evil","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"eve"}]}`},
	})
	r := f.run()
	for _, c := range []struct {
		check, resource string
		want            int
	}{
		{"k8s-privileged", "", 4},
		{"k8s-privileged", "Deployment shop/bad", 1},
		{"k8s-privileged", "Deployment kube-system/dns", 1},
		{"k8s-privileged", "ReplicaSet shop/alone", 1},
		{"k8s-privileged", "Pod shop/web-1-disguised", 1}, // says that a harmless deployment started it
		{"k8s-privileged", "ReplicaSet kube", 0},
		{"k8s-network-policy-missing", "", 1},
		{"k8s-network-policy-missing", "Namespace shop", 1},
		{"k8s-rbac-everything", "", 2},
		{"k8s-rbac-secrets", "", 2},
		{"k8s-rbac-cluster-admin", "system:evil", 1},
	} {
		if n := found(r, filecheck.Fail, c.check, c.resource); n != c.want {
			t.Errorf("%s %q: %d, want %d", c.check, c.resource, n, c.want)
		}
	}
	for _, x := range r.Findings {
		want := strings.Contains(x.Resource, "kube-system") || strings.HasSuffix(x.Resource, " cluster-admin") || strings.HasSuffix(x.Resource, "system:controller:x")
		if x.System != want || x.Line != 0 || x.File != "" {
			t.Errorf("%+v", x)
		}
	}
	if r.Incomplete() || r.Read["Pod"] != 4 || r.System.Fail == 0 || !r.Cluster {
		t.Errorf("%+v", r)
	}
	for _, p := range f.paths {
		if strings.Contains(p, "secret") || strings.Contains(p, "configmap") {
			t.Error(p)
		}
	}
	if !slices.Contains(f.paths, groupsPath) || len(f.paths) < len(lists)+1 {
		t.Error(f.paths)
	}
}

// The roles and bindings as Kubernetes 1.37 and kubeadm make them, and others
// that took their name and label.
func TestDefaultRoles(t *testing.T) {
	const role, bind = "/apis/rbac.authorization.k8s.io/v1/clusterroles", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	label := `,"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}}`
	nodes := `{"metadata":{"name":"system:kubelet-api-admin"` + label + `,"rules":[{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["nodes"]},{"verbs":["proxy"],"apiGroups":[""],"resources":["nodes"]},{"verbs":["*"],"apiGroups":[""],"resources":["nodes/proxy","nodes/log"]}]}`
	issuer := `{"metadata":{"name":"system:service-account-issuer-discovery"` + label + `,"rules":[{"verbs":["get"],"nonResourceURLs":["/.well-known/openid-configuration","/.well-known/openid-configuration/","/openid/v1/jwks","/openid/v1/jwks/"]}]}`
	trust := `{"metadata":{"name":"system:cluster-trust-bundle-discovery"` + label + `,"rules":[{"verbs":["get","list","watch"],"apiGroups":["certificates.k8s.io"],"resources":["clustertrustbundles"]}]}`
	self := `{"metadata":{"name":"system:basic-user"` + label + `,"rules":[{"verbs":["create"],"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews","selfsubjectrulesreviews"]}]}`
	to := func(name, role, kind, who string) string {
		return `{"metadata":{"name":"` + name + `"` + label + `,"roleRef":{"kind":"ClusterRole","name":"` + role + `"},"subjects":[{"kind":"` + kind + `","name":"` + who + `"}]}`
	}
	own := to("kubeadm:apiserver-kubelet-client", "system:kubelet-api-admin", "User", "kube-apiserver-kubelet-client")
	all := []string{own, to("system:service-account-issuer-discovery", "system:service-account-issuer-discovery", "Group", "system:serviceaccounts"),
		to("system:cluster-trust-bundle-discovery", "system:cluster-trust-bundle-discovery", "Group", "system:serviceaccounts"), to("system:basic-user", "system:basic-user", "Group", "system:authenticated")}
	wrong := func(s string) string {
		return strings.Replace(s, `"rules":[`, `"rules":[{"verbs":["create"],"apiGroups":[""],"resources":["pods"]},`, 1)
	}
	for name, c := range map[string]struct {
		roles, bindings []string
		want            []string
	}{
		"defaults":           {[]string{nodes, issuer, trust, self}, all, nil},
		"changed defaults":   {[]string{nodes, wrong(issuer), wrong(trust), wrong(self)}, all, []string{all[1], all[2], all[3]}},
		"rights for another": {[]string{nodes}, []string{own, to("system:x", "system:kubelet-api-admin", "User", "eve")}, []string{nodes}},
		"copied name":        {[]string{strings.Replace(nodes, "kubelet-api-admin", "kubelet-api-admim", 1)}, []string{to("system:x", "system:kubelet-api-admim", "User", "kube-apiserver-kubelet-client")}, []string{"system:kubelet-api-admim"}},
		"everybody":          {[]string{issuer}, []string{to("system:x", "system:service-account-issuer-discovery", "Group", "system:unauthenticated")}, []string{"system:x"}},
	} {
		r := newFake(t, map[string][]string{role: c.roles, bind: c.bindings}).run()
		got := map[string]bool{}
		for _, f := range r.Findings {
			if f.Status == filecheck.Fail && !f.System {
				got[f.Resource[strings.LastIndex(f.Resource, " ")+1:]] = true
			}
		}
		for _, w := range c.want {
			if found := slices.ContainsFunc(slices.Collect(maps.Keys(got)), func(s string) bool { return strings.Contains(w, `"name":"`+s+`"`) || s == w }); !found {
				t.Errorf("%s: no finding for %.60s in %v", name, w, got)
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
	f := newFake(t, map[string][]string{bind: all})
	f.code = map[string]int{role: 403}
	if r := f.run(); found(r, filecheck.Unknown, "k8s-rbac-everyone", "") < 3 || found(r, filecheck.Fail, "k8s-rbac-everyone", "") != 0 {
		t.Errorf("roles that could not be read: %+v", r.Findings)
	}
}

func TestWhatMayNotBeRead(t *testing.T) {
	pods := []string{item("shop", "p", "p1", "", `,"spec":`+strings.Replace(good, `"serviceAccountName":"own",`, "", 1))}
	f := newFake(t, map[string][]string{"/api/v1/namespaces": {item("", "shop", "n1", "", "")}, "/api/v1/pods": pods})
	policies, cron := "/apis/networking.k8s.io/v1/networkpolicies", "/apis/batch/v1/cronjobs"
	f.code = map[string]int{policies: 403, cron: 403, "/api/v1/serviceaccounts": 500, "/api/v1/services": 302}
	r := f.run()
	for check, want := range map[string]string{
		"k8s-network-policy-missing": "NetworkPolicy", "k8s-network-policy-open": "NetworkPolicy", "k8s-privileged": "CronJob", "k8s-service-open": "Service",
	} {
		ok := slices.ContainsFunc(r.Findings, func(x filecheck.Finding) bool {
			return x.Check == check && x.Status == filecheck.Unknown && strings.Contains(x.Detail, want)
		})
		if !ok || found(r, filecheck.Fail, check, "") != 0 {
			t.Errorf("%s is not unknown", check)
		}
	}
	if found(r, filecheck.Unknown, "k8s-default-account-token", "Pod shop/p") != 1 || found(r, filecheck.Unknown, "k8s-ingress-no-tls", "") != 0 {
		t.Errorf("%+v", r.Findings)
	}
	text, _ := json.Marshal(r)
	if !r.Incomplete() || len(r.Notes) != 4 || strings.Contains(string(text), testToken) || strings.Contains(string(text), "text of the server") {
		t.Errorf("%s", text)
	}

	f.code = map[string]int{groupsPath: 403}
	if r := f.run(); found(r, filecheck.Fail, "k8s-network-policy-missing", "") != 0 || found(r, filecheck.Unknown, "k8s-network-policy-missing", "Namespace shop") != 1 {
		t.Errorf("%+v", r.Findings)
	}
	f.code, f.items[groupsPath] = nil, []string{`{"name":"cilium.io"}`}
	if r := f.run(); found(r, filecheck.Unknown, "k8s-network-policy-missing", "Namespace shop") != 1 || r.Incomplete() {
		t.Errorf("%+v", r.Findings)
	}
}

func TestBusyAndLimits(t *testing.T) {
	oldPage, oldTotal, oldPause := maxPage, maxTotal, pause
	defer func() { maxPage, maxTotal, pause = oldPage, oldTotal, oldPause }()
	pause = time.Millisecond
	f := newFake(t, map[string][]string{"/api/v1/namespaces": {item("", "shop", "n1", "", "")}})
	f.code["/api/v1/pods"] = 429
	if r := f.run(); found(r, filecheck.Unknown, "k8s-privileged", "") != 1 {
		t.Errorf("%+v", r.Findings)
	}
	tries := 0
	for _, p := range f.paths {
		if p == "/api/v1/pods" {
			tries++
		}
	}
	if tries != 3 {
		t.Errorf("%d tries", tries)
	}
	f.code = nil
	maxPage = 100
	if r := f.run(); found(r, filecheck.Unknown, "k8s-namespace-standard", "") != 1 || !strings.Contains(r.Notes[0].Text, "larger") {
		t.Errorf("%+v", r.Notes)
	}
	maxPage, maxTotal = oldPage, 60
	if r := f.run(); !r.Incomplete() || found(r, filecheck.Unknown, "k8s-privileged", "") != 1 {
		t.Errorf("%+v", r.Notes)
	}
}

func TestKeysAndServers(t *testing.T) {
	f := newFake(t, nil)
	server, ca := "server: "+f.URL, ", certificate-authority-data: "+f.ca()
	dir := t.TempDir()
	marker := filepath.Join(dir, "started")
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(testToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, cluster, user, want string }{
		{"token", server + ca, "token: " + testToken, ""},
		{"token in a file", server + ca, "tokenFile: '" + filepath.ToSlash(filepath.Join(dir, "token")) + "'", ""},
		{"wrong token", server + ca, "token: wrong", "401"},
		{"unknown authority", server, "token: " + testToken, "certificate"},
		{"other name", server + ca + ", tls-server-name: other.test", "token: " + testToken, "certificate"},
		{"no check of the certificate", server + ", insecure-skip-tls-verify: true", "token: " + testToken, "insecure-skip-tls-verify"},
		{"no TLS", "server: " + strings.Replace(f.URL, "https", "http", 1), "token: " + testToken, "https"},
		{"another program", server + ca, "exec: {apiVersion: v1, command: touch, args: ['" + filepath.ToSlash(marker) + "']}", "another program"},
		{"old plugin", server + ca, "auth-provider: {name: gcp}", "another program"},
		{"password", server + ca, "username: a, password: b", "not supported"},
		{"other user", server + ca, "token: a, as: b", "not supported"},
		{"no key", server + ca, "", "no token"},
		{"broken authority", server + ", certificate-authority-data: eA==", "token: a", "certificate authority"},
		{"key in two lines", server + ca, `token: "a\nb"`, "characters"},
		{"nobody there", "server: https://127.0.0.1:1" + ca, "token: a", "no answer"},
	} {
		_, _, err := Run(context.Background(), Options{Kubeconfig: config(t, c.cluster, c.user)})
		switch {
		case c.want == "" && err != nil, c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v", c.name, err)
		case err != nil && (strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "127.0.0.1:"+f.URL[strings.LastIndex(f.URL, ":")+1:]+"/")):
			t.Errorf("%s shows too much: %v", c.name, err)
		}
	}
	if exists(marker) {
		t.Error("a program of the kubeconfig was started")
	}
}

func TestWhereTheConfigComesFrom(t *testing.T) {
	f := newFake(t, nil)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBECONFIG", "")
	if _, _, err := Run(context.Background(), Options{}); err == nil || !strings.Contains(err.Error(), "no kubeconfig") {
		t.Error(err)
	}

	pod := t.TempDir()
	host, port, _ := strings.Cut(strings.TrimPrefix(f.URL, "https://"), ":")
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	ca, _ := base64.StdEncoding.DecodeString(f.ca())
	for name, text := range map[string]string{"token": testToken, "ca.crt": string(ca)} {
		if err := os.WriteFile(filepath.Join(pod, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, name, err := Run(context.Background(), Options{podFolder: pod}); err != nil || !strings.Contains(name, "pod") {
		t.Error(name, err)
	}

	// The first file has the context, the second the cluster and the user.
	one, two := filepath.Join(home, "one"), config(t, "server: "+f.URL+", certificate-authority-data: "+f.ca(), "token: "+testToken)
	if err := os.WriteFile(one, []byte("current-context: b\ncontexts: [{name: b, context: {cluster: c, user: u}}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", strings.Join([]string{filepath.Join(home, "none"), one, two}, string(os.PathListSeparator)))
	for want, o := range map[string]Options{"b": {}, "a": {Context: "a"}} {
		if _, name, err := Run(context.Background(), o); err != nil || name != want {
			t.Error(name, err)
		}
	}
	if _, _, err := Run(context.Background(), Options{Context: "none"}); err == nil || !strings.Contains(err.Error(), "no context") {
		t.Error(err)
	}
}
