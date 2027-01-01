package cloudposture

import (
	"cmp"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The audit log of a Kubernetes API server says who asked for what, and the API
// server itself checked the name. These checks read that log. Reports that other
// programs send about a cluster go to handleKubernetesEvent.
//
// Names that stand for a normal part of a cluster are exact and are only one
// part of an excuse. Three names can be borrowed: whoever may create tokens or
// pods in a namespace can act as its accounts, whoever may approve certificates
// can get one for a name such as system:kube-controller-manager, and a caller
// may ask to act as somebody else. So the excuse also needs a second fact, the
// real caller counts and not the borrowed name, and such certificates are
// reported.

const (
	manyClusterSecrets = 20 // different secrets within an hour
	kubeSystem         = "kube-system"
	kubeAccount        = "system:serviceaccount:"
	controllerManager  = "system:kube-controller-manager"

	certificateController = kubeAccount + "kube-system:certificate-controller"
)

// deployers put in place what is written in a repository. What they do is still
// shown, one level lower: the question is then who changed the repository.
var deployers = []string{
	kubeAccount + "argocd:argocd-application-controller",
	kubeAccount + "flux-system:kustomize-controller",
	kubeAccount + "flux-system:helm-controller",
}

// podMakers are the accounts of Kubernetes itself that turn a workload into
// pods or into other workloads.
var podMakers = []string{
	controllerManager,
	kubeAccount + "kube-system:replicaset-controller", kubeAccount + "kube-system:daemon-set-controller",
	kubeAccount + "kube-system:statefulset-controller", kubeAccount + "kube-system:job-controller",
	kubeAccount + "kube-system:cronjob-controller", kubeAccount + "kube-system:deployment-controller",
	kubeAccount + "kube-system:replication-controller",
}

// cleaners remove what was inside a deleted namespace.
var cleaners = []string{controllerManager, kubeAccount + "kube-system:namespace-controller", kubeAccount + "kube-system:generic-garbage-collector"}

// secretKeepers must look at every object of a cluster, secrets too.
var secretKeepers = append([]string{kubeAccount + "kube-system:resourcequota-controller", kubeAccount + "kube-system:persistent-volume-binder",
	kubeAccount + "kube-system:expand-controller", kubeAccount + "kube-system:storage-version-migrator-controller"}, cleaners...)

// nodePrograms need access to their computer and can do nothing else with it:
// each image comes from its maker's registry and starts its own program.
// needsName lists those without an entry point, where arguments alone would
// start any other program in the image.
var nodePrograms = map[string]string{
	"registry.k8s.io/kube-proxy":                            "/usr/local/bin/kube-proxy",
	"docker.io/kindest/kindnetd":                            "/bin/kindnetd",
	"quay.io/prometheus/node-exporter":                      "/bin/node_exporter",
	"quay.io/brancz/kube-rbac-proxy":                        "/usr/local/bin/kube-rbac-proxy",
	"registry.k8s.io/sig-storage/csi-node-driver-registrar": "/csi-node-driver-registrar",
	"registry.k8s.io/sig-storage/livenessprobe":             "/livenessprobe",
	"registry.k8s.io/dns/k8s-dns-node-cache":                "/node-cache",
}

var needsName = []string{"registry.k8s.io/kube-proxy", "docker.io/kindest/kindnetd"}

var (
	// Anyone may ask whether the server lives, and how to sign in to it.
	openPaths = regexp.MustCompile(`^/((healthz|livez|readyz)(/[\w./-]*)?|version|openid/v1/jwks|\.well-known/openid-configuration)/?$`)
	overview  = regexp.MustCompile(`^/(apis?(/[\w.-]+){0,2}|openapi/v[23](/[\w./-]*)?)/?$`)
	// Folders of a computer. The first are harmless, the next hold the door to
	// every container or its keys, and a program may not write to the last.
	plainFolders  = regexp.MustCompile(`^/(lib/modules|(var/)?run/xtables\.lock|var/log|var/lib/kubelet/(plugins|plugins_registry|device-plugins)|etc/(localtime|machine-id|os-release|resolv\.conf|ssl/certs|ca-certificates)|usr/share/ca-certificates)(/.*)?$`)
	keyFolders    = regexp.MustCompile(`^/($|(etc|var|var/lib|(var/)?run)$|(var/)?run/(docker|containerd|crio|k3s|podman)|etc/(kubernetes|shadow|ssh)(/|$)|(root|home|proc/1)(/|$)|var/lib/(kubelet|etcd|docker|containerd|rancher)(/|$))`)
	systemFolders = regexp.MustCompile(`^/(etc|boot|proc|sys|dev|usr|bin|sbin|lib|lib64|opt/cni|var/spool/cron)(/|$)`)
	programFolder = regexp.MustCompile(`^/(usr|s?bin)(/|$)`)
	strongRights  = regexp.MustCompile(`^right (ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|SYS_RAWIO|BPF)$`)
	rolledOut     = regexp.MustCompile(`-[a-z0-9]{1,10}$`)
	ownStatics    = []string{"etcd-", "kube-apiserver-", "kube-controller-manager-", "kube-scheduler-"}
	openRoles     = []string{"system:public-info-viewer", "system:discovery", "system:basic-user", "system:service-account-issuer-discovery"}
	partRoles     = []string{"cluster-admin", "admin", "edit", "view"}
	kubeletCalls  = regexp.MustCompile(`(?i)^/+(run|exec|attach|portforward|cri|configz|debug)(/|$)`)
	everyGroup    = []string{"Group:system:unauthenticated", "User:system:anonymous", "Group:system:authenticated", "Group:system:serviceaccounts"}
)

type clusterWatch struct {
	deployers []string
	told      *core.ManyWatch // one alert a day for one cause
	usual     *core.ManyWatch // silent for a month after the first time
	secrets   *core.ManyWatch
	gone      *core.ManyWatch // namespaces that somebody deleted
	known     *core.ManyWatch // workloads that were judged when they were made
}

func newClusterWatch(own []string) *clusterWatch {
	return &clusterWatch{
		deployers: append(slices.Clone(deployers), own...),
		told:      core.NewManyWatch(1, 24*time.Hour, false),
		usual:     core.NewManyWatch(1, 24*time.Hour, true),
		secrets:   core.NewManyWatch(manyClusterSecrets, time.Hour, true),
		gone:      core.NewManyWatch(1, 24*time.Hour, false),
		known:     core.NewManyWatch(1, 7*24*time.Hour, false),
	}
}

// fromCluster reports a line of a cluster's audit log that 1-SEC read itself.
func fromCluster(event *core.SecurityEvent) bool {
	return getStringDetail(event, "provider") == "kubernetes" && core.FromAuditLog(event)
}

// clusterCall is one answered call with the parts that every check needs.
type clusterCall struct {
	event                               *core.SecurityEvent
	user, verb, what, kind, name, space string
	nobody                              bool // the caller did not sign in
	deployer                            bool
	changes                             bool
}

func (c *clusterCall) is(names []string) bool { return slices.Contains(names, c.user) }

// place names the object in words.
func (c *clusterCall) place() string {
	text := strings.TrimSpace(c.what + " " + c.name)
	if c.space != "" {
		text += " in the namespace " + c.space
	}
	return truncateText(text)
}

func (c *clusterCall) who() string {
	who := cmp.Or(c.user, "An unnamed account")
	if as := getStringDetail(c.event, "impersonated_user"); as != "" {
		who += " (acting as " + as + ")"
	}
	return truncateText(who)
}

func (m *Manager) checkCluster(event *core.SecurityEvent) {
	if refused(event) || getStringDetail(event, "dry_run") == "true" {
		return // an attempt, or a question. Nothing changed
	}
	c := &clusterCall{event: event, user: getStringDetail(event, "user"), kind: getStringDetail(event, "resource_type"),
		name: getStringDetail(event, "resource"), space: getStringDetail(event, "namespace")}
	c.verb, c.what, _ = strings.Cut(getStringDetail(event, "action"), " ")
	c.nobody = c.user == "system:anonymous" || slices.Contains(strings.Split(getStringDetail(event, "groups"), ","), "system:unauthenticated")
	c.deployer = c.is(m.cluster.deployers)
	c.changes = slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, c.verb)
	if c.kind == "namespaces" && c.verb == "delete" {
		m.cluster.gone.Add(cmp.Or(c.space, c.name), "x")
	}
	if c.nobody {
		m.checkNobody(c)
		return
	}
	switch _, sub, _ := strings.Cut(c.what, "/"); {
	case c.kind == "pods" && (sub == "exec" || sub == "attach"), c.kind == "nodes" && sub == "proxy":
		m.checkSession(c, sub)
	case event.Type == "k8s_rbac_change":
		if strings.HasSuffix(c.kind, "bindings") {
			m.checkBinding(c)
		} else {
			m.checkRole(c)
		}
	case event.Type == "k8s_admission":
		m.checkWorkload(c, sub)
	case event.Type == "k8s_network_policy":
		m.checkNetworkRule(c)
	case c.kind == "secrets" && !c.changes:
		m.checkSecretRead(c)
	case c.kind == "certificatesigningrequests" && sub == "approval":
		m.checkCertificate(c)
	}
}

func (m *Manager) tellCluster(c *clusterCall, severity core.Severity, title, text, kind string) {
	if c.deployer && severity < core.SeverityHigh {
		severity = core.SeverityLow
		text += " A deployment tool did this, so check who changed its repository."
	}
	m.observe(c.event, severity, title, text, kind)
}

// checkNobody reports a caller without an account who got an answer.
func (m *Manager) checkNobody(c *clusterCall) {
	// Encoded or doubled slashes must not turn one path into another.
	asked := getStringDetail(c.event, "path")
	plain := asked == path.Clean("/"+asked) || asked == path.Clean("/"+asked)+"/"
	reading := c.verb == "get" || c.verb == "list" || c.verb == "head" || c.verb == "options"
	if reading && plain && c.kind == "" && openPaths.MatchString(asked) {
		return
	}
	// A new machine reads this to find out which cluster it joins.
	if c.verb == "get" && c.what == "configmaps" && c.space == "kube-public" && c.name == "cluster-info" {
		return
	}
	// Programs ask whether they may do something before they do it.
	if c.kind == "selfsubjectaccessreviews" || c.kind == "selfsubjectrulesreviews" || c.kind == "selfsubjectreviews" {
		return
	}
	severity, why := core.SeverityHigh, "It could read this without a password or key."
	switch {
	case reading && plain && c.kind == "" && overview.MatchString(asked):
		severity, why = core.SeverityLow, "It only saw which kinds of objects exist."
	case c.changes || strings.HasSuffix(c.what, "/exec") || strings.HasSuffix(c.what, "/attach") || c.kind == "secrets":
		severity, why = core.SeverityCritical, "Whoever reaches this address can do the same, without a password or key."
	}
	if !m.cluster.told.Add("nobody "+c.event.SourceIP+" "+severity.String(), "x") {
		return
	}
	m.tellCluster(c, severity, "Cluster Answered A Stranger",
		fmt.Sprintf("A caller from %s without an account ran %s on %s, and the cluster did it. %s Remove the rights of system:anonymous and system:unauthenticated, and turn anonymous access off. MITRE ATT&CK T1190, T1078.", cmp.Or(c.event.SourceIP, "an unknown address"), c.verb, cmp.Or(c.place(), truncateText(asked)), why),
		"k8s_anonymous_access")
}

// checkSession reports somebody who opened a program inside a container.
func (m *Manager) checkSession(c *clusterCall, sub string) {
	if sub == "proxy" { // straight to the program that runs the containers of one computer
		_, rest, _ := strings.Cut(getStringDetail(c.event, "path"), "/proxy")
		if text, err := url.PathUnescape(rest); err == nil {
			rest = text
		}
		if !kubeletCalls.MatchString(path.Clean("/"+rest)) || !m.cluster.told.Add("session "+c.user+" proxy", "x") {
			return
		}
		m.tellCluster(c, core.SeverityHigh, "Commands Sent Around The Cluster's Rules",
			fmt.Sprintf("%s called %s of the computer %s through the API server. This runs commands in containers without the usual checks and records. Take the right to nodes/proxy away from this account. MITRE ATT&CK T1609.", c.who(), truncateText(rest), c.name),
			"k8s_exec")
		return
	}
	severity, why := core.SeverityLow, "People do this to look for a fault. Ask if nobody expected it."
	space, _, isProgram := accountParts(c.user)
	switch {
	case c.space == kubeSystem:
		severity, why = core.SeverityMedium, "The pods there run the cluster itself and hold its strongest rights."
	case isProgram && space != c.space:
		severity, why = core.SeverityMedium, "This is the account of a program from another namespace. Programs seldom do this, and a stolen account of a pod does."
	}
	key := c.space
	if severity > core.SeverityLow {
		key += "/" + c.name
	}
	if m.cluster.told.Add("session "+c.user+" "+key, "x") {
		m.tellCluster(c, severity, "Somebody Entered A Running Container",
			fmt.Sprintf("%s opened %s from %s. %s MITRE ATT&CK T1609.", c.who(), c.place(), cmp.Or(c.event.SourceIP, "an unknown address"), why), "k8s_exec")
	}
}

func accountParts(user string) (space, name string, ok bool) {
	rest, ok := strings.CutPrefix(user, kubeAccount)
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":")
}

// ownStart reports the API server itself, which writes its standard roles when
// it starts. The address is the real one of the connection, so only a program
// on that computer can have it.
func (c *clusterCall) ownStart() bool {
	address, err := netip.ParseAddr(c.event.SourceIP)
	return c.user == "system:apiserver" && err == nil && address.IsLoopback() && (strings.HasPrefix(c.name, "system:") || slices.Contains(partRoles, c.name))
}

func (m *Manager) checkBinding(c *clusterCall) {
	role, kind := getStringDetail(c.event, "role"), getStringDetail(c.event, "role_kind")
	if c.verb == "delete" || c.verb == "deletecollection" || c.ownStart() {
		return
	}
	var subjects []string
	if text := getStringDetail(c.event, "subjects"); text != "" {
		subjects = strings.Split(text, "\n")
	}
	if getStringDetail(c.event, "request_recorded") != "true" {
		m.unknownRights(c)
		if role == "" && len(subjects) == 0 {
			return
		}
	}
	everywhere := c.kind == "clusterrolebindings"
	where := "in the whole cluster"
	if !everywhere {
		where = "in the namespace " + c.space
	}
	admin := role == "cluster-admin" && kind != "Role"
	worst, title, why, alert, whom := core.SeverityInfo, "", "", "", ""
	worse := func(severity core.Severity, t, w, a, subject string) {
		if severity > worst {
			worst, title, why, alert, whom = severity, t, w, a, subject
		}
	}
	const adminTitle, adminAlert = "Kubernetes Cluster-Admin Binding", "k8s_cluster_admin_binding"
	for _, subject := range subjects {
		_, name, _ := strings.Cut(subject, ":")
		_, account, _ := strings.Cut(name, "/")
		all := slices.Contains(everyGroup, subject)
		switch {
		case admin && all:
			worse(core.SeverityCritical, adminTitle, "That is everybody who can reach the cluster or runs anything in it. Remove this binding now.", adminAlert, subject)
		case all && (slices.Contains(openRoles, role) && kind == "ClusterRole" || role == "kubeadm:bootstrap-signer-clusterinfo" && kind == "Role" && c.space == "kube-public"):
			// standard rights that only tell how to sign in
		case all && (subject == everyGroup[0] || subject == everyGroup[1]):
			worse(core.SeverityHigh, "Cluster Opened To Strangers", "These rights need no account at all. Remove this binding unless everybody may see this.", "k8s_open_to_everyone", subject)
		case all:
			severity := core.SeverityLow
			if role == "admin" || role == "edit" || role == "view" {
				severity = core.SeverityMedium
			}
			worse(severity, "Cluster Rights Given To Every Account", "Every account and every program in the cluster now has them. At some providers that is anyone with an account there.", "k8s_open_to_everyone", subject)
		case !admin:
		case strings.HasPrefix(subject, "ServiceAccount:") && account == "default":
			worse(core.SeverityHigh, adminTitle, "Every pod there uses this account unless it names another one, so one broken program is enough to take over.", adminAlert, subject)
		case name == "kubeadm:cluster-admins" && c.name == name:
			worse(core.SeverityLow, adminTitle, "The program kubeadm does this when it makes a cluster.", adminAlert, subject)
		case everywhere || c.space == kubeSystem:
			worse(core.SeverityMedium, adminTitle, "It can read every secret and change everything. Confirm it, or give only the rights that are needed.", adminAlert, subject)
		default:
			worse(core.SeverityLow, adminTitle, "It can do everything in this namespace.", adminAlert, subject)
		}
	}
	if worst > core.SeverityInfo && m.cluster.told.Add("bind "+c.space+"/"+c.name+" "+role+" "+whom, "x") {
		m.tellCluster(c, worst, title,
			fmt.Sprintf("%s gave %s the role %s %s (%s). %s MITRE ATT&CK T1098.006.", c.who(), truncateText(strings.Replace(whom, ":", " ", 1)), truncateText(role), where, truncateText(c.name), why), alert)
	}
}

// unknownRights says so when the log does not hold what a change was about.
func (m *Manager) unknownRights(c *clusterCall) {
	if !m.cluster.told.Add("unknown "+c.user, "x") {
		return
	}
	severity := core.SeverityMedium
	if c.user == certificateController {
		severity = core.SeverityLow // it only approves computers of the cluster
	}
	m.tellCluster(c, severity, "Cluster Rights Changed, Contents Not Recorded",
		fmt.Sprintf("%s changed %s. The audit log does not say which rights or for whom, so 1-SEC cannot tell whether this is harmless. Look at the object itself. To see it next time, set the level Request for roles, bindings and certificate requests in the audit policy. MITRE ATT&CK T1098.006.", c.who(), c.place()),
		"k8s_contents_unknown")
}

func (m *Manager) checkRole(c *clusterCall) {
	if c.verb == "delete" || c.verb == "deletecollection" || c.ownStart() ||
		c.user == kubeAccount+"kube-system:clusterrole-aggregation-controller" { // it only adds up other roles
		return
	}
	rules, _ := c.event.Details["rules"].([]any)
	if getStringDetail(c.event, "request_recorded") != "true" {
		m.unknownRights(c)
	}
	severity, title, why, alert := core.SeverityInfo, "", "", ""
	worse := func(s core.Severity, t, w, a string) {
		if s > severity {
			severity, title, why, alert = s, t, w, a
		}
	}
	for _, entry := range rules {
		rule, _ := entry.(map[string]any)
		has := func(key string, words ...string) bool {
			list, _ := rule[key].([]any)
			return slices.ContainsFunc(list, func(v any) bool { s, _ := v.(string); return slices.Contains(words, s) })
		}
		named := rule["resourceNames"] != nil
		level := core.SeverityMedium
		if c.kind == "roles" {
			level = core.SeverityLow
		}
		switch {
		case has("verbs", "*") && has("resources", "*"):
			worse(level, "Kubernetes RBAC Wildcard Permissions", "Whoever gets this role can do everything, like an administrator. Name only what is needed.", "k8s_rbac_wildcard")
		case has("verbs", "escalate", "bind", "*") && has("resources", "clusterroles", "roles") && !named,
			(has("verbs", "impersonate") || has("verbs", "*") && has("resources", "users", "groups")) && !named,
			has("verbs", "approve", "*") && has("resources", "signers"):
			worse(level, "Cluster Role That Can Give Itself More Rights", "Whoever gets this role can make itself an administrator or act as somebody else.", "k8s_rbac_wildcard")
		case has("verbs", "get", "list", "watch", "*") && has("resources", "secrets", "*") && !named:
			worse(core.SeverityLow, "Kubernetes Secrets Access Granted", "Whoever gets this role can read every password and key there.", "k8s_secrets_access")
		}
	}
	if severity > core.SeverityInfo && m.cluster.told.Add("role "+c.space+"/"+c.name+" "+title, "x") {
		m.tellCluster(c, severity, title, fmt.Sprintf("%s wrote %s. %s MITRE ATT&CK T1098.006.", c.who(), c.place(), why), alert)
	}
}

// riskyAccess judges what a pod may do with the computer it runs on.
func riskyAccess(event *core.SecurityEvent) (severity core.Severity, privileged bool, words []string) {
	for _, access := range strings.Split(getStringDetail(event, "host_access"), "\n") {
		level := core.SeverityInfo
		folder, isFolder := strings.CutPrefix(access, "folder ")
		folder, onlyRead := strings.CutSuffix(folder, " (read only)")
		folder = path.Clean("/" + folder)
		switch {
		case access == "privileged" || access == "hostProcess":
			level, privileged = core.SeverityMedium, true
		case access == "hostPID" || access == "hostIPC" || strongRights.MatchString(access):
			level = core.SeverityMedium
		case access == "hostNetwork":
			level = core.SeverityLow
		case !isFolder || plainFolders.MatchString(folder):
		case keyFolders.MatchString(folder):
			level = core.SeverityMedium
		case systemFolders.MatchString(folder):
			if level = core.SeverityMedium; onlyRead {
				level = core.SeverityLow
			}
		}
		if level > core.SeverityInfo {
			words = append(words, access)
		}
		severity = max(severity, level)
	}
	return severity, privileged, words
}

// onlyNodePrograms reports a workload made of known programs for the computers
// of a cluster, each started as its maker intended.
func onlyNodePrograms(event *core.SecurityEvent) bool {
	text := getStringDetail(event, "containers")
	if text == "" || getStringDetail(event, "hooks") == "true" || getStringDetail(event, "request_recorded") != "true" {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		image, program, _ := strings.Cut(line, "|")
		image, _, _ = strings.Cut(image, "@")
		if at := strings.LastIndexByte(image, ':'); at > strings.LastIndexByte(image, '/') {
			image = image[:at]
		}
		own, ok := nodePrograms[image]
		if program == "(arguments)" && !slices.Contains(needsName, image) {
			program = own
		}
		if !ok || program != "" && program != own {
			return false
		}
		for _, mount := range strings.Split(getStringDetail(event, "mounts"), "\n") {
			if mount = path.Clean("/" + mount); mount != "/" && (own == mount || strings.HasPrefix(own, mount+"/")) || programFolder.MatchString(mount) {
				return false // something else can lie where the program was
			}
		}
	}
	return true
}

func (m *Manager) checkWorkload(c *clusterCall, sub string) {
	owner := getStringDetail(c.event, "owner")
	kind, name, _ := strings.Cut(owner, "/")
	made := c.is(podMakers) && owner != ""
	static := getStringDetail(c.event, "static_pod") == "true"
	if getStringDetail(c.event, "request_recorded") != "true" {
		if !c.is(podMakers) && m.cluster.told.Add("unknown workloads", "x") {
			m.tellCluster(c, core.SeverityLow, "New Workloads, Contents Not Recorded",
				fmt.Sprintf("%s changed %s. The audit log does not say what it may do with its computer, and the same is true for other workloads. Set the level Request for workloads in the audit policy, so that 1-SEC can check them.", c.who(), c.place()),
				"k8s_contents_unknown")
		}
		if getStringDetail(c.event, "host_access") == "" {
			return
		}
	}
	severity, privileged, words := riskyAccess(c.event)
	if sub == "ephemeralcontainers" && severity < core.SeverityMedium {
		m.checkSession(c, sub)
		return
	}
	if severity == core.SeverityInfo {
		return
	}
	if !made {
		m.cluster.known.Add("workload "+c.space+"/"+strings.ToLower(c.name), "x")
	}
	if onlyNodePrograms(c.event) {
		return
	}
	note := ""
	switch {
	case made:
		// The workload itself was judged when somebody made it. The number of
		// a rollout or a run stands at the end of the name.
		for range 3 {
			if m.cluster.known.Full("workload " + c.space + "/" + strings.ToLower(name)) {
				return
			}
			name = rolledOut.ReplaceAllString(name, "")
		}
		severity, note = core.SeverityLow, " Kubernetes made it from the "+kind+", which is older than this log."
		c.name = name
	case static:
		node, isNode := strings.CutPrefix(c.user, "system:node:")
		if isNode && c.space == kubeSystem && slices.ContainsFunc(ownStatics, func(s string) bool { return c.name == s+node }) {
			return
		}
		note = " It comes from a file on that computer and not from the API, so whoever wrote the file had access to the computer."
	}
	if space, account, ok := accountParts(c.user); ok && account == "default" && severity == core.SeverityMedium {
		severity, note = core.SeverityHigh, fmt.Sprintf(" The account is the one that pods in %s get when they name no other. A program inside a pod seldom makes such a workload, and an intruder in it does.", space)
	}
	// A build server makes a new pod for every job, always with the same rights.
	same := c.kind + "/" + c.name
	if c.kind == "pods" && !made {
		same = "pods of " + c.user
	}
	if !m.cluster.told.Add("workload "+c.space+"/"+same+" "+strings.Join(words, ","), "x") {
		return
	}
	title, alert := "Container With Access To Its Computer", "k8s_host_namespace"
	if privileged {
		title, alert = "Privileged Container Admitted", "k8s_privileged_container"
	}
	m.tellCluster(c, severity, title,
		fmt.Sprintf("%s made %s with: %s. A program in it can take over the computer. Drivers and monitoring need this, other programs do not.%s MITRE ATT&CK T1610, T1611.", c.who(), c.place(), truncateText(strings.Join(words, ", ")), note), alert)
}

func (m *Manager) checkNetworkRule(c *clusterCall) {
	deleted := strings.HasPrefix(c.verb, "delete")
	if !deleted && !(c.verb != "create" && getStringDetail(c.event, "open_ingress") == "true") {
		return
	}
	// The name alone would be enough for an intruder who borrowed it.
	if deleted && c.is(cleaners) && m.cluster.gone.Full(c.space) || !m.cluster.told.Add("network "+c.user+" "+c.space, "x") {
		return
	}
	title, did := "Kubernetes Network Policy Deleted", "deleted"
	if !deleted {
		title, did = "Kubernetes Network Policy Opened", "changed"
	}
	m.tellCluster(c, core.SeverityMedium, title,
		fmt.Sprintf("%s %s %s. Pods there may now be reached from everywhere in the cluster. Put it back unless a stricter rule replaces it. MITRE ATT&CK T1562.007.", c.who(), did, c.place()), "k8s_netpol_deleted")
}

func (m *Manager) checkSecretRead(c *clusterCall) {
	groups := strings.Split(getStringDetail(c.event, "groups"), ",")
	if strings.HasPrefix(c.user, "system:node:") && slices.Contains(groups, "system:nodes") || c.user == "system:apiserver" || c.is(secretKeepers) || c.deployer {
		return
	}
	if c.verb == "get" {
		if m.cluster.secrets.Add(c.user, c.space+"/"+c.name) {
			m.tellCluster(c, core.SeverityMedium, "Many Cluster Secrets Read",
				fmt.Sprintf("Within an hour %s read %d different secrets from %s, the last one %s. Programs read the few they need. If nobody can explain it, stop this account and replace every secret it could read. MITRE ATT&CK T1552.007.", c.who(), manyClusterSecrets, cmp.Or(c.event.SourceIP, "an unknown address"), c.place()),
				"k8s_secrets_read")
		}
		return
	}
	if c.space != "" && c.space != kubeSystem {
		return // one namespace is a day's work
	}
	severity, why := core.SeverityMedium, "People seldom need all of them at once."
	_, account, isProgram := accountParts(c.user)
	switch {
	case isProgram && account != "default":
		severity, why = core.SeverityLow, "Some programs that look after certificates or passwords do this. Check that this one is yours."
	case isProgram:
		severity, why = core.SeverityHigh, "This is the account that pods get when they name no other, and it should see no secrets."
	case strings.ReplaceAll(getStringDetail(c.event, "selector"), " ", "") == "owner=helm":
		severity, why = core.SeverityLow, "It asked only for the records of installed Helm packages. These can hold passwords too."
	}
	if m.cluster.usual.Add("secrets "+c.user+" "+severity.String(), "x") {
		where := "of the whole cluster"
		if c.space != "" {
			where = "in the namespace " + c.space
		}
		m.tellCluster(c, severity, "All Cluster Secrets Read At Once",
			fmt.Sprintf("%s read all secrets %s from %s. %s MITRE ATT&CK T1552.007.", c.who(), where, cmp.Or(c.event.SourceIP, "an unknown address"), why), "k8s_secrets_read")
	}
}

// checkCertificate reports a client certificate for a name that belongs to the
// cluster itself. Kubernetes refuses only the group system:masters here.
// https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/
func (m *Manager) checkCertificate(c *clusterCall) {
	if signer := getStringDetail(c.event, "signer"); signer == "" {
		m.unknownRights(c)
		return
	} else if signer != "kubernetes.io/kube-apiserver-client" {
		return // the other signers check the name themselves
	}
	data, err := base64.StdEncoding.DecodeString(getStringDetail(c.event, "certificate_request"))
	block, _ := pem.Decode(data)
	if err != nil || block == nil {
		m.unknownRights(c)
		return
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		m.unknownRights(c)
		return
	}
	for _, name := range append(slices.Clone(request.Subject.Organization), request.Subject.CommonName) {
		if (strings.HasPrefix(name, "system:") || name == "kubeadm:cluster-admins") && name != "system:authenticated" && m.cluster.told.Add("certificate "+name, "x") {
			m.tellCluster(c, core.SeverityHigh, "Certificate For A Name Of The Cluster Itself",
				fmt.Sprintf("%s approved a client certificate for %q. Whoever holds it acts as that part of the cluster, and the log then shows its name. A certificate cannot be taken back before it ends. Remove the rights of this name or replace the cluster's certificate authority. MITRE ATT&CK T1098, T1036.", c.who(), truncateText(name)),
				"k8s_system_certificate")
			return
		}
	}
}
