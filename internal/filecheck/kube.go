package filecheck

import (
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/awspolicy"
)

// object is one Kubernetes object.
type object struct {
	v               *value
	kind            string
	name, namespace string
	src             *source // nil for an object of a running cluster
	system          bool
	once            string
}

// index answers questions about other objects of the same run.
type index struct {
	objects  map[string]*object // kind/namespace/name
	policies map[string]bool    // namespaces with a NetworkPolicy
	busy     map[string]bool    // namespaces with pods; only for a running cluster
	plugins  string             // network plugins with policies of their own kind
	unread   map[string]bool    // kinds that the account may not read; only for a running cluster
}

func (s *scan) kubernetes(src *source, v *value) {
	part := ""
	switch kind := v.get("kind").str(); {
	case strings.HasSuffix(kind, "List") && v.fields["items"] != nil:
		part = "items"
	case kind == "Template" && v.fields["objects"] != nil: // of OpenShift
		part = "objects"
	}
	if part != "" {
		items, known := v.get(part).each()
		if !known {
			s.note(src.name, v.line, true, "the items of this list are filled in later, so they are not checked")
		}
		for _, item := range items {
			if item.kind == dict {
				s.kubernetes(src, item)
			}
		}
		return
	}
	kind := v.get("kind").str()
	if kind == "Kustomization" {
		s.note(src.name, v.line, false, "the changes of a Kustomization are not applied here. For the final result run: kubectl kustomize FOLDER | 1sec check --files -")
		return
	}
	s.keep(&object{v: v, kind: kind, src: src})
}

func (s *scan) keep(o *object) {
	meta := o.v.get("metadata")
	o.name, o.namespace = shown(meta.get("name")), shown(meta.get("namespace"))
	if start := shown(meta.get("generateName")); o.name == "" && start != "" {
		o.name = start + "..."
	}
	if s.values += o.v.size(); s.values > maxKept {
		if s.report.Dropped == 0 {
			file := ""
			if o.src != nil {
				file = o.src.name
			}
			s.note(file, o.v.line, true, "too many Kubernetes objects for one run. This one and the following are not checked")
		}
		s.report.Dropped++
		return
	}
	s.objects = append(s.objects, o)
	s.index.objects[o.kind+"/"+o.namespace+"/"+o.name] = o
	if o.kind == "NetworkPolicy" {
		s.index.policies[o.namespace] = true
	}
}

func (v *value) size() int {
	if v == nil {
		return 0
	}
	n := 1
	for _, item := range v.items {
		n += item.size()
	}
	for _, item := range v.fields {
		n += item.size()
	}
	return n
}

// shown is a name for people. A part that is filled in later shows as three dots.
func shown(v *value) string {
	if v == nil {
		return ""
	}
	if v.kind == later {
		return v.text + "..." + v.suffix
	}
	return v.text
}

func (s *scan) runObject(o *object) {
	name := o.kind + " " + o.name
	if o.namespace != "" {
		name = o.kind + " " + o.namespace + "/" + o.name
	}
	t := target{kind: o.kind, level: "object", name: name, namespace: o.namespace, v: o.v, block: o.v, src: o.src, system: o.system, once: o.once}
	s.run(&t)
	found, other := pods(o.kind, o.v)
	if other && o.src != nil {
		s.note(o.src.name, o.v.line, false, "%s: a part of this kind can start programs in a form that is not known here, and is not checked", clip(name, 120))
	}
	for _, pod := range found {
		p := t
		if p.name = name; pod.name != "" {
			p.name += ", step " + pod.name
			p.once += "/" + pod.name
		}
		s.runPod(&p, pod.v)
	}
}

func (s *scan) runPod(t *target, pod *value) {
	p := *t
	p.level, p.kind, p.v, p.pod = "pod", "", pod, pod
	s.run(&p)
	for _, part := range []string{"containers", "initContainers", "ephemeralContainers"} {
		containers, known := pod.get(part).each()
		if !known {
			containers = []*value{pod.get(part)}
		}
		for _, c := range containers {
			ct := p
			ct.level, ct.v, ct.block = "container", c, c
			ct.name = strings.TrimSpace(p.name + ", container " + shown(c.get("name")))
			if ct.once != "" {
				ct.once += "/" + shown(c.get("name"))
			}
			s.run(&ct)
		}
	}
}

const (
	baseline   = "baseline"
	restricted = "restricted"
)

var (
	onContainer = []string{"container"}
	onPod       = []string{"pod"}
	onBoth      = []string{"pod", "container"}

	safeCapabilities = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
		"SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
	safeSysctls = []string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
		"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time",
		"net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes", "net.ipv4.tcp_rmem",
		"net.ipv4.tcp_wmem", "net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat"}
	safeVolumes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret"}
)

// podChecks follow the Kubernetes Pod Security Standards where standard is set.
// The others follow the NSA and CISA Kubernetes hardening guide.
var podChecks = []check{
	{"k8s-privileged", High, baseline, "Container runs privileged",
		"A privileged container has almost the same rights as root on the node. One break-in takes the whole node.",
		"Remove privileged: true. If one capability is enough, add only that one.", onContainer, notTrue("securityContext.privileged")},
	{"k8s-host-pid", High, baseline, "Pod sees the processes of the node",
		"Programs in the pod can look into all processes of the node, including their environment and secrets.",
		"Remove hostPID: true.", onPod, notTrue("hostPID")},
	{"k8s-host-ipc", High, baseline, "Pod shares memory channels with the node",
		"Programs in the pod can read and change shared memory of other programs on the node.",
		"Remove hostIPC: true.", onPod, notTrue("hostIPC")},
	{"k8s-host-network", High, baseline, "Pod uses the network of the node",
		"The pod can listen to traffic of the node, reach services that only listen on the node, and network policies do not apply to it.",
		"Remove hostNetwork: true and publish ports with a Service.", onPod, notTrue("hostNetwork")},
	{"k8s-host-cgroup", High, baseline, "Container uses the cgroup view of the node",
		"The container sees how the node groups and limits all its programs.",
		"Remove hostCgroupNamespace: true.", onContainer, notTrue("hostCgroupNamespace")},
	{"k8s-host-process", High, baseline, "Windows container runs on the node itself",
		"A HostProcess container has the rights of an account of the Windows node.",
		"Remove windowsOptions.hostProcess: true.", onBoth, notTrue("securityContext.windowsOptions.hostProcess")},
	{"k8s-capabilities-added", High, baseline, "Container gets strong extra rights",
		"Capabilities such as SYS_ADMIN or NET_ADMIN split the power of root. Many of them are enough to take over the node.",
		"Remove the capability from capabilities.add.", onContainer, addedCapabilities},
	{"k8s-host-path-sensitive", High, baseline, "Pod mounts a sensitive folder of the node",
		"With the container runtime socket, the files of the kubelet or the system folders, a pod can take over the node.",
		"Remove the hostPath volume. Use a PersistentVolumeClaim for data, or the API of Kubernetes for information about the node.", onPod, hostPaths(true)},
	{"k8s-host-path", Medium, baseline, "Pod mounts a folder of the node",
		"Files of the node are shared with the pod, and a mistake in the path or the rights opens more of the node.",
		"Use a PersistentVolumeClaim, a configMap or an emptyDir instead of hostPath.", onPod, hostPaths(false)},
	{"k8s-host-port", Medium, baseline, "Container opens a port on the node",
		"The port is open on the address of the node and goes around Services and often around network policies.",
		"Remove hostPort and use a Service.", onContainer, hostPorts},
	{"k8s-probe-host", Low, baseline, "Health check goes to another host",
		"The kubelet sends the request from the node. A chosen host lets the pod's author reach addresses that the pod cannot reach.",
		"Remove the host field of the health check or lifecycle hook.", onContainer, probeHosts},
	{"k8s-apparmor-off", Medium, baseline, "AppArmor is turned off",
		"AppArmor limits the files and functions that a broken-in container can use.",
		"Use appArmorProfile type RuntimeDefault, or remove the setting.", onBoth, appArmor},
	{"k8s-selinux", Medium, baseline, "Own SELinux user, role or type",
		"A chosen SELinux label can lift the wall between the container and the node.",
		"Remove seLinuxOptions.user and role, and use only the container types.", onBoth, seLinux},
	{"k8s-proc-mount", High, baseline, "Protected parts of /proc are open",
		"Without the mask, a container can read and change settings of the kernel.",
		"Remove procMount: Unmasked.", onContainer, procMount(false)},
	{"k8s-seccomp-off", Medium, baseline, "The system call filter is turned off",
		"The filter blocks rarely used kernel functions, which are a common way out of a container.",
		"Use seccompProfile type RuntimeDefault.", onBoth, oneOf("securityContext.seccompProfile.type", "RuntimeDefault", "Localhost")},
	{"k8s-sysctls", Medium, baseline, "Pod changes kernel settings that are not safe",
		"These settings can affect other pods on the node or the node itself.",
		"Remove the entry from sysctls, or set it on the node on purpose.", onPod, sysctls},

	{"k8s-seccomp-default", Low, restricted, "No system call filter is asked for",
		"Without a setting, many clusters start containers without the filter for rarely used kernel functions.",
		"Set securityContext.seccompProfile.type: RuntimeDefault for the pod.", onContainer, seccompSet},
	{"k8s-privilege-escalation", Medium, restricted, "Programs can gain more rights than they started with",
		"Programs such as sudo or a setuid file can make a normal user root inside the container.",
		"Set securityContext.allowPrivilegeEscalation: false.", onContainer, escalation},
	{"k8s-run-as-non-root", Medium, restricted, "Container may run as root",
		"Root inside a container has far more ways to break out, and owns files on mounted volumes.",
		"Set securityContext.runAsNonRoot: true and use an image with a normal user.", onContainer, unlessOwnUsers(nonRoot)},
	{"k8s-run-as-root", Medium, restricted, "Container is told to run as root",
		"Root inside a container has far more ways to break out, and owns files on mounted volumes.",
		"Set runAsUser to a number above 0, for example 10001.", onBoth, unlessOwnUsers(rootUser)},
	{"k8s-capabilities-kept", Low, restricted, "Container keeps rights it probably does not need",
		"By default a container keeps about 14 rights of root. Most programs need none of them.",
		"Set capabilities.drop: [ALL]. Only NET_BIND_SERVICE may be added back.", onContainer, droppedCapabilities},
	{"k8s-proc-mount-own-users", Low, restricted, "Protected parts of /proc are open, in a pod with its own users",
		"With hostUsers: false the container has few rights on the node, but it still sees and reaches more of the kernel.",
		"Remove procMount: Unmasked, unless the pod starts containers itself.", onContainer, procMount(true)},
	{"k8s-volume-types", Low, restricted, "Volume type goes around the storage rules of the cluster",
		"Such a volume names a server or disk directly, so the administrator cannot decide who may use it.",
		"Use a PersistentVolumeClaim.", onPod, volumeTypes},

	{"k8s-read-only-root", Low, "", "Container can change its own program files",
		"An attacker can put tools into the running container or change its programs.",
		"Set securityContext.readOnlyRootFilesystem: true and mount an emptyDir where the program writes.", onContainer, readOnlyRoot},
	{"k8s-memory-limit", Low, "", "No memory limit",
		"One container can use all memory of the node, so that other pods are stopped.",
		"Set resources.limits.memory.", onContainer, memoryLimit},
	{"k8s-image-latest", Low, "", "Image without a fixed version",
		"The same file can start a different program tomorrow. A changed or replaced image comes in unseen.",
		"Name a version, or better a digest: image: name:1.2.3 or name@sha256:...", onContainer, imageVersion},
	{"k8s-default-account-token", Low, "", "Pod gets a key to the cluster API that it did not ask for",
		"Each pod with the default account gets its key as a file. A broken-in program can use it, and rights given to this account count for all such pods.",
		"Set automountServiceAccountToken: false, or give the pod its own service account.", onPod, accountToken},
	{"k8s-secret-in-env", High, "", "Password or key written in the file",
		"Everybody who can read the file, its history or the object in the cluster can read the value.",
		"Put the value in a Secret that is not in this repository and use valueFrom.secretKeyRef. Replace the value, because it is known now.", onContainer, secretEnv},
}

// kubeChecks look at the other objects.
var kubeChecks = []check{
	{"k8s-rbac-everything", High, "", "Role allows everything",
		"Who has this role can read all secrets and change everything in its reach.",
		"List the resources and verbs that are really used.", roles, roleRules(everything)},
	{"k8s-rbac-escalate", High, "", "Role can give itself more rights",
		"The verbs escalate, bind and impersonate, and making tokens for service accounts, lead from a small role to all rights.",
		"Remove these verbs. Let an administrator hand out rights.", roles, roleRules(escalates)},
	{"k8s-rbac-secrets", Medium, "", "Role reads secrets of all namespaces",
		"Secrets hold passwords and keys of all programs in the cluster, also of the system.",
		"Use a Role in one namespace, and name the secrets with resourceNames.", []string{"ClusterRole"}, roleRules(readsSecrets)},
	{"k8s-rbac-exec", Medium, "", "Role can run commands in running pods",
		"With pods/exec, pods/attach or nodes/proxy a person gets the rights and secrets of every pod in reach.",
		"Remove these resources from the role. Give them for a short time when they are needed.", roles, roleRules(runsCommands)},
	{"k8s-rbac-cluster-admin", High, "", "All rights are given with cluster-admin",
		"The account can do everything. If its key is stolen, the cluster is lost.",
		"Bind a role with only the rights that are needed.", bindings, clusterAdmin},
	{"k8s-rbac-anonymous", High, "", "Rights for callers that did not sign in",
		"Everybody who reaches the cluster API has these rights, without a key.",
		"Remove system:anonymous and system:unauthenticated from the subjects.", bindings, anonymous},
	{"k8s-rbac-everyone", Medium, "", "Rights for every account of the cluster",
		"Each pod has a service account, so every broken-in pod gets these rights.",
		"Name the accounts that need the role.", bindings, everyone},
	{"k8s-service-external-ips", Medium, "", "Service claims outside addresses",
		"A Service with externalIPs can pull traffic of other pods to this address toward itself (CVE-2020-8554).",
		"Remove externalIPs and use a load balancer.", []string{"Service"}, externalIPs},
	{"k8s-service-open", Low, "", "Service is open outside the cluster",
		"A NodePort opens the port on each node. A load balancer without source ranges is open to everybody.",
		"Use ClusterIP with an Ingress, or set loadBalancerSourceRanges. Skip this check when the service is public on purpose.", []string{"Service"}, openService},
	{"k8s-ingress-no-tls", Medium, "", "Ingress without TLS",
		"Passwords and data cross the network in readable form.",
		"Add a tls section with a certificate.", []string{"Ingress"}, ingressTLS},
	{"k8s-ingress-snippet", Medium, "", "Ingress adds its own server configuration",
		"Snippet annotations put text into the configuration of ingress-nginx. This was used to read all secrets of the cluster (CVE-2021-25742).",
		"Remove the snippet annotations and keep allow-snippet-annotations off.", []string{"Ingress"}, ingressSnippet},
	{"k8s-network-policy-open", Medium, "", "Network policy lets everything in",
		"The policy looks like protection, but allows every sender on every port.",
		"Name the allowed senders in from, and the ports.", []string{"NetworkPolicy"}, openPolicy},
	{"k8s-network-policy-missing", Low, "", "Namespace without a network policy",
		"Every pod of the cluster can reach every pod in this namespace. One broken-in pod can attack all others.",
		"Add a NetworkPolicy that denies incoming traffic, then allow what is needed.", []string{"Namespace"}, missingPolicy},
	{"k8s-namespace-standard", Low, "", "Namespace accepts dangerous pods",
		"Nothing stops a privileged pod in this namespace.",
		"Set the label pod-security.kubernetes.io/enforce to baseline or restricted.", []string{"Namespace"}, namespaceStandard},
	{"k8s-secret-in-file", High, "", "Values of a Secret are written in the file",
		"Base64 is no encryption. Everybody who can read the file or its history can read the values.",
		"Create the Secret outside the repository, or use sealed or external secrets. Replace the values, because they are known now.", []string{"Secret"}, secretFile},
}

// notTrue passes unless the switch is on.
func notTrue(where string) func(*target) outcome {
	return func(t *target) outcome {
		v := t.v.at(where)
		name := where[strings.LastIndex(where, ".")+1:]
		switch v.truth() {
		case yes:
			return fail(v, "%s is true", name)
		case unclear:
			return unknown(v, "%s is filled in later", name)
		}
		return pass()
	}
}

// oneOf passes when the setting is missing or has one of these values.
func oneOf(where string, good ...string) func(*target) outcome {
	return func(t *target) outcome {
		v := t.v.at(where)
		switch v.is(good...) {
		case no:
			return fail(v, "%s is %s", where[strings.Index(where, ".")+1:], shown(v))
		case unclear:
			return unknown(v, "%s is filled in later", where[strings.Index(where, ".")+1:])
		}
		return pass()
	}
}

func (t *target) privileged() bool { return t.v.at("securityContext.privileged").truth() == yes }

func (t *target) windows() bool { return t.pod.at("os.name").is("windows") == yes }

// inherited reads a setting of the container, or else of its pod.
func (t *target) inherited(where string) *value {
	if v := t.v.at("securityContext." + where); v != nil {
		return v
	}
	return t.pod.at("securityContext." + where)
}

func addedCapabilities(t *target) outcome {
	var r tally
	v := t.v.at("securityContext.capabilities.add")
	items, known := v.each()
	for _, c := range items {
		switch c.is(safeCapabilities...) {
		case no:
			r.fail(c, "adds %s", shown(c))
		case unclear:
			known = false
		}
	}
	if !known {
		r.unknown(v, "a capability is filled in later")
	}
	return r.result()
}

func droppedCapabilities(t *target) outcome {
	if t.privileged() || t.windows() {
		return outcome{}
	}
	caps := t.v.at("securityContext.capabilities")
	dropped, known := caps.get("drop").texts()
	if !slices.Contains(dropped, "ALL") {
		if !known {
			return unknown(caps, "capabilities.drop is filled in later")
		}
		return fail(caps, "capabilities.drop does not have ALL")
	}
	added, _ := caps.get("add").texts()
	for _, c := range added {
		if c != "NET_BIND_SERVICE" && slices.Contains(safeCapabilities, c) {
			return fail(caps, "adds %s back", c)
		}
	}
	return pass()
}

func hostPorts(t *target) outcome {
	if t.pod.get("hostNetwork").truth() == yes {
		return outcome{} // the cluster then sets hostPort by itself
	}
	var r tally
	ports, known := t.v.get("ports").each()
	for _, p := range ports {
		v := p.get("hostPort")
		switch n, a := v.number(); {
		case a == yes && n != 0:
			r.fail(v, "hostPort %d", n)
		case a == unclear:
			r.unknown(v, "a hostPort is filled in later")
		}
	}
	if !known {
		r.unknown(t.v.get("ports"), "the ports are filled in later")
	}
	return r.result()
}

func probeHosts(t *target) outcome {
	var r tally
	for _, where := range []string{"livenessProbe", "readinessProbe", "startupProbe", "lifecycle.postStart", "lifecycle.preStop"} {
		for _, way := range []string{".httpGet.host", ".tcpSocket.host"} {
			switch v := t.v.at(where + way); v.is("") {
			case no:
				r.fail(v, "%s names the host %s", where, shown(v))
			case unclear:
				r.unknown(v, "the host of %s is filled in later", where)
			}
		}
	}
	return r.result()
}

// Files that programs commonly need, and that hold nothing secret.
var harmlessHostPaths = []string{"/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/etc/ssl/certs", "/etc/pki", "/etc/ca-certificates",
	"/usr/share/ca-certificates", "/usr/local/share/ca-certificates", "/etc/machine-id", "/etc/os-release", "/lib/modules", "/usr/lib/modules", "/run/xtables.lock"}

var sensitiveHostPaths = []string{"/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot", "/run", "/var/run", "/usr", "/bin", "/sbin", "/lib", "/lib64",
	"/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/etcd", "/var/lib/rancher", "/var/spool/cron"}

func under(file string, folders []string) bool {
	return slices.ContainsFunc(folders, func(f string) bool { return file == f || strings.HasPrefix(file, f+"/") })
}

func sensitivePath(p string) bool {
	p = path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	if p == "/" || p == "/var" || p == "/var/lib" || p == "/c:" {
		return true
	}
	return under(p, sensitiveHostPaths) && !under(p, harmlessHostPaths)
}

// hostPaths reports each volume in one of two checks, by how bad the folder is.
func hostPaths(sensitive bool) func(*target) outcome {
	return func(t *target) outcome {
		var r tally
		volumes, known := t.v.get("volumes").each()
		for _, v := range volumes {
			host := v.get("hostPath")
			if host == nil {
				continue
			}
			p := host.get("path")
			switch {
			case host.kind == later:
				r.unknown(v, "a volume is filled in later")
			case p != nil && p.kind == later && !sensitivePath(p.text+"x"):
				if sensitive {
					r.unknown(p, "the path of a hostPath volume is filled in later")
				} else {
					r.fail(p, "hostPath %s", shown(p))
				}
			case sensitivePath(shown(p)) == sensitive:
				r.fail(v, "hostPath %s", shown(p))
			}
		}
		if !known {
			r.unknown(t.v.get("volumes"), "the volumes are filled in later")
		}
		return r.result()
	}
}

func volumeTypes(t *target) outcome {
	var r tally
	volumes, known := t.v.get("volumes").each()
	for _, v := range volumes {
		if v.kind != dict || v.open {
			known = false
			continue
		}
		var kinds []string
		for _, key := range v.keys {
			if key != "name" && v.get(key) != nil {
				kinds = append(kinds, key)
			}
		}
		if len(kinds) > 0 && !anyOf(kinds, safeVolumes...) && !slices.Contains(kinds, "hostPath") {
			r.fail(v, "volume %s has the type %s", shown(v.get("name")), kinds[0])
		}
	}
	if !known {
		r.unknown(t.v.get("volumes"), "a volume is filled in later")
	}
	return r.result()
}

func appArmor(t *target) outcome {
	if o := oneOf("securityContext.appArmorProfile.type", "RuntimeDefault", "Localhost")(t); o.status != Pass || t.level != "pod" {
		return o
	}
	// The older form is an annotation of the pod with the name of the container.
	var r tally
	for _, at := range []string{"metadata.annotations", "spec.template.metadata.annotations", "spec.jobTemplate.spec.template.metadata.annotations", "template.metadata.annotations"} {
		notes := t.block.at(at)
		if notes == nil || notes.kind != dict {
			continue
		}
		for _, key := range notes.keys {
			v := notes.fields[key]
			if !strings.HasPrefix(key, "container.apparmor.security.beta.kubernetes.io/") || v.is("runtime/default") == yes {
				continue
			}
			switch {
			case v.kind != scalar:
				r.unknown(v, "an AppArmor annotation is filled in later")
			case !strings.HasPrefix(v.text, "localhost/"):
				r.fail(v, "the annotation for %s says %s", path.Base(key), v.text)
			}
		}
	}
	return r.result()
}

func seLinux(t *target) outcome {
	var r tally
	options := t.v.at("securityContext.seLinuxOptions")
	for _, key := range []string{"type", "user", "role"} {
		good := []string{""}
		if key == "type" {
			good = []string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}
		}
		switch v := options.get(key); v.is(good...) {
		case no:
			r.fail(v, "seLinuxOptions.%s is %s", key, shown(v))
		case unclear:
			r.unknown(v, "seLinuxOptions.%s is filled in later", key)
		}
	}
	return r.result()
}

func sysctls(t *target) outcome {
	var r tally
	items, known := t.v.at("securityContext.sysctls").each()
	for _, item := range items {
		switch v := item.get("name"); v.is(safeSysctls...) {
		case no:
			r.fail(v, "sets %s", shown(v))
		case unclear:
			known = false
		}
	}
	if !known {
		r.unknown(t.v.at("securityContext.sysctls"), "a kernel setting is filled in later")
	}
	return r.result()
}

func seccompSet(t *target) outcome {
	if t.privileged() || t.windows() {
		return outcome{}
	}
	switch v := t.inherited("seccompProfile.type"); v.is("RuntimeDefault", "Localhost") {
	case yes:
		return pass()
	case absent:
		return fail(t.v.get("securityContext"), "seccompProfile is not set for the pod or the container")
	case unclear:
		return unknown(v, "seccompProfile is filled in later")
	}
	return outcome{} // turned off, which has its own check
}

func escalation(t *target) outcome {
	if t.privileged() || t.windows() {
		return outcome{}
	}
	switch v := t.v.at("securityContext.allowPrivilegeEscalation"); v.truth() {
	case no:
		return pass()
	case absent:
		return fail(t.v.get("securityContext"), "allowPrivilegeEscalation is not set, and the default is true")
	case unclear:
		return unknown(v, "allowPrivilegeEscalation is filled in later")
	default:
		return fail(v, "allowPrivilegeEscalation is true")
	}
}

// ownUsers says if root in this pod is a normal user on the node. The standard
// then lets a container run as root, since Kubernetes 1.35.
func (t *target) ownUsers() answer {
	switch t.pod.get("hostUsers").truth() {
	case no:
		return yes
	case unclear:
		return unclear
	}
	return no
}

// unlessOwnUsers is for a check that does not count in a pod with its own users.
func unlessOwnUsers(run func(*target) outcome) func(*target) outcome {
	return func(t *target) outcome {
		o := run(t)
		if t.pod != nil && o.status == Fail {
			switch t.ownUsers() {
			case yes:
				return pass()
			case unclear:
				return unknown(t.pod.get("hostUsers"), "hostUsers is filled in later")
			}
		}
		return o
	}
}

func procMount(own bool) func(*target) outcome {
	run := oneOf("securityContext.procMount", "Default")
	if !own {
		return unlessOwnUsers(run)
	}
	return func(t *target) outcome {
		if t.ownUsers() != yes {
			return outcome{} // the other check covers it
		}
		return run(t)
	}
}

func nonRoot(t *target) outcome {
	pod := t.pod.at("securityContext.runAsNonRoot")
	if pod.truth() == no {
		return fail(pod, "runAsNonRoot is false for the pod")
	}
	switch v := t.inherited("runAsNonRoot"); v.truth() {
	case yes:
		return pass()
	case unclear:
		return unknown(v, "runAsNonRoot is filled in later")
	case no:
		return fail(v, "runAsNonRoot is false")
	}
	if n, a := t.inherited("runAsUser").number(); a == yes && n > 0 {
		return fail(t.v.get("securityContext"), "runAsNonRoot is not set. User %d is set, but nothing refuses a later change to root", n)
	}
	return fail(t.v.get("securityContext"), "runAsNonRoot is not set for the pod or the container")
}

func rootUser(t *target) outcome {
	v := t.v.at("securityContext.runAsUser")
	switch n, a := v.number(); {
	case a == unclear:
		return unknown(v, "runAsUser is filled in later")
	case a == yes && n == 0:
		return fail(v, "runAsUser is 0")
	}
	return pass()
}

func readOnlyRoot(t *target) outcome {
	switch v := t.v.at("securityContext.readOnlyRootFilesystem"); v.truth() {
	case yes:
		return pass()
	case unclear:
		return unknown(v, "readOnlyRootFilesystem is filled in later")
	default:
		return fail(t.v.get("securityContext"), "readOnlyRootFilesystem is not true")
	}
}

func memoryLimit(t *target) outcome {
	v := t.v.at("resources.limits.memory")
	if v == nil {
		v = t.pod.at("resources.limits.memory")
	}
	switch {
	case v == nil:
		return fail(t.v.get("resources"), "resources.limits.memory is not set")
	case v.kind != scalar && v.text == "" && v.suffix == "":
		return unknown(v, "the memory limit is filled in later")
	}
	return pass()
}

func imageVersion(t *target) outcome {
	v := t.v.get("image")
	if v == nil {
		return unknown(t.v, "no image is named here")
	}
	return imageTag(v)
}

// imageTag looks at the version of an image name. A name with a placeholder can
// still have a known end.
func imageTag(v *value) outcome {
	end := v.text
	if v.kind != scalar {
		end = v.suffix
		if v.kind != later || !strings.ContainsAny(end, ":@") {
			return unknown(v, "the image is filled in later")
		}
	}
	if strings.Contains(end, "@") {
		return pass()
	}
	name := end[strings.LastIndex(end, "/")+1:]
	_, tag, _ := strings.Cut(name, ":")
	switch tag {
	case "":
		return fail(v, "image %s has no version, so it means latest", shown(v))
	case "latest":
		return fail(v, "image %s", shown(v))
	}
	return pass()
}

func accountToken(t *target) outcome {
	account := t.pod.get("serviceAccountName")
	if account == nil {
		account = t.pod.get("serviceAccount")
	}
	if account.is("", "default") == no {
		return pass()
	}
	v := t.pod.get("automountServiceAccountToken")
	switch v.truth() {
	case no:
		return pass()
	case unclear:
		return unknown(v, "automountServiceAccountToken is filled in later")
	case absent:
		if o := t.scan.index.objects["ServiceAccount/"+t.namespace+"/default"]; o != nil && o.v.get("automountServiceAccountToken").truth() == no {
			return pass()
		}
		if t.scan.index.unread["ServiceAccount"] {
			return unknown(v, "uses the default service account, and the setting of this account was not read")
		}
	}
	if account.is("", "default") == unclear {
		return unknown(account, "the service account is filled in later")
	}
	return fail(v, "uses the default service account with its key")
}

func secretEnv(t *target) outcome {
	var r tally
	items, _ := t.v.get("env").each()
	for _, e := range items {
		v := e.get("value")
		r.secret(v, shown(e.get("name")), writtenSecret(e.get("name").str(), v.str()), false)
	}
	for _, part := range []string{"command", "args"} {
		words, _ := t.v.get(part).each()
		option := ""
		for _, w := range words {
			name, text, ok := strings.Cut(w.str(), "=")
			if !strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \n") {
				name, text, ok = option, w.str(), option != ""
			}
			option = ""
			switch {
			case ok && !strings.HasPrefix(text, "-"):
				r.secret(w, name, writtenSecret(strings.TrimLeft(name, "-"), text), false)
			case !ok:
				option = name
			}
			if what := secretIn(w.str()); what != "" {
				r.fail(w, "%s is written here", what)
			}
		}
	}
	return r.result()
}

func subjects(t *target, r *tally, f func(kind, name string, v *value)) {
	items, known := t.v.get("subjects").each()
	for _, s := range items {
		name := s.get("name")
		if name == nil || name.kind != scalar {
			known = false
			continue
		}
		f(s.get("kind").str(), name.text, s)
	}
	if !known {
		r.unknown(t.v.get("subjects"), "an account is filled in later")
	}
}

func clusterAdmin(t *target) outcome {
	role := t.v.at("roleRef.name")
	switch role.is("cluster-admin") {
	case no, absent:
		return pass()
	case unclear:
		return unknown(role, "the role is filled in later")
	}
	var r tally
	subjects(t, &r, func(kind, name string, v *value) {
		// Only the certificate authority of the cluster hands out these two groups.
		if kind != "Group" || name != "system:masters" && name != "kubeadm:cluster-admins" {
			r.fail(v, "%s %s has the role cluster-admin", kind, name)
		}
	})
	return r.result()
}

func anonymous(t *target) outcome {
	return wideBinding(t, false, "system:anonymous", "system:unauthenticated")
}

func everyone(t *target) outcome {
	return wideBinding(t, true, "system:authenticated", "system:serviceaccounts")
}

func wideBinding(t *target, known bool, names ...string) outcome {
	var r tally
	subjects(t, &r, func(_, name string, v *value) {
		if !slices.Contains(names, name) {
			return
		}
		switch role := shown(t.v.at("roleRef.name")); t.onlyPublicFacts(known) {
		case no:
			r.fail(v, "%s has the role %s", name, role)
		case unclear:
			r.unknown(v, "%s has the role %s. What it allows could not be read", name, role)
		}
	})
	return r.result()
}

// Paths without secrets. Kubernetes opens the first ones to everybody, and the
// others to those with an account.
var (
	openPaths  = []string{"/healthz", "/livez", "/readyz", "/version", "/version/"}
	knownPaths = []string{"/api", "/api/*", "/apis", "/apis/*", "/openapi", "/openapi/*", "/swagger.json", "/swagger-2.0.0.pb-v1", "/swaggerapi", "/swaggerapi/*",
		"/.well-known/openid-configuration", "/.well-known/openid-configuration/", "/openid/v1/jwks", "/openid/v1/jwks/"}
)

// onlyPublicFacts says if the bound role shows just what Kubernetes itself shows
// to everybody, or to everybody with an account. The content decides and not the
// name, because the name can be given to any role.
func (t *target) onlyPublicFacts(account bool) answer {
	name, kind, where := t.v.at("roleRef.name").str(), t.v.at("roleRef.kind").str(), t.namespace
	if kind == "ClusterRole" {
		where = ""
	}
	o := t.scan.index.objects[kind+"/"+where+"/"+name]
	switch {
	case o == nil && t.scan.index.unread[kind]:
		return unclear
	case o == nil && kind == "ClusterRole" && (name == "system:public-info-viewer" || account && slices.Contains([]string{"system:basic-user", "system:discovery",
		"system:service-account-issuer-discovery", "system:cluster-trust-bundle-discovery"}, name)):
		return yes // in files, where the roles of the cluster itself are missing
	case o == nil:
		return no
	}
	rules, known := o.v.get("rules").each()
	if !known || len(rules) == 0 && o.v.get("aggregationRule") != nil {
		return no
	}
	for _, r := range rules {
		if !publicRule(r, account) {
			return no
		}
	}
	return yes
}

func publicRule(r *value, account bool) bool {
	verbs, ok1 := r.get("verbs").texts()
	urls, ok2 := r.get("nonResourceURLs").texts()
	resources, ok3 := r.get("resources").texts()
	names, ok4 := r.get("resourceNames").texts()
	groups, ok5 := r.get("apiGroups").texts()
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return false
	}
	paths := openPaths
	if account {
		paths = append(slices.Clone(openPaths), knownPaths...)
	}
	only := func(list []string, allowed ...string) bool {
		return len(list) > 0 && !slices.ContainsFunc(list, func(s string) bool { return !slices.Contains(allowed, s) })
	}
	switch {
	case len(resources) == 0:
		return only(verbs, "get") && only(urls, paths...)
	case len(urls) > 0:
		return false
	case only(resources, "configmaps"):
		return only(verbs, "get") && only(names, "cluster-info") // the address of the cluster, for new nodes
	case !account:
		return false
	case only(resources, "clustertrustbundles"): // certificates of authorities, without keys
		return only(verbs, "get", "list", "watch") && only(groups, "certificates.k8s.io")
	}
	return only(verbs, "create") && only(resources, "selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews") &&
		only(groups, "authorization.k8s.io", "authentication.k8s.io") // a question about oneself
}

func externalIPs(t *target) outcome {
	v := t.v.at("spec.externalIPs")
	items, known := v.each()
	switch {
	case !known:
		return unknown(v, "externalIPs is filled in later")
	case len(items) > 0:
		return fail(v, "externalIPs has %d address(es)", len(items))
	}
	return pass()
}

var internalBalancer = map[string]string{
	"service.beta.kubernetes.io/aws-load-balancer-internal":   "true",
	"service.beta.kubernetes.io/aws-load-balancer-scheme":     "internal",
	"service.beta.kubernetes.io/azure-load-balancer-internal": "true",
	"networking.gke.io/load-balancer-type":                    "Internal",
	"cloud.google.com/load-balancer-type":                     "Internal",
}

func openService(t *target) outcome {
	v := t.v.at("spec.type")
	if v.is("NodePort") == yes {
		return fail(v, "type is NodePort")
	}
	switch v.is("LoadBalancer") {
	case unclear:
		return unknown(v, "the type is filled in later")
	case no, absent:
		return pass()
	}
	notes := t.v.at("metadata.annotations")
	for key, want := range internalBalancer {
		if a := notes.get(key).is(want); a == yes || a == unclear && notes.kind == dict {
			if a == yes {
				return pass()
			}
			return unknown(notes, "%s is filled in later", key)
		}
	}
	ranges := t.v.at("spec.loadBalancerSourceRanges")
	items, known := ranges.each()
	for _, item := range items {
		if openRange(item) == yes {
			return fail(item, "the load balancer accepts all addresses")
		}
	}
	switch {
	case !known || notes != nil && notes.kind != dict:
		return unknown(ranges, "the source ranges or annotations are filled in later")
	case len(items) > 0:
		return pass()
	case t.v.at("spec.loadBalancerClass") != nil:
		return unknown(v, "the class of the load balancer decides if it is public")
	}
	return fail(v, "a load balancer without loadBalancerSourceRanges")
}

// openRange says if an address range is (nearly) the whole internet.
func openRange(v *value) answer {
	if v == nil || v.kind == null {
		return absent
	}
	if v.kind == scalar {
		v4, v6 := awspolicy.OpensToAll(v.text)
		_, err1 := netip.ParsePrefix(strings.TrimSpace(v.text))
		_, err2 := netip.ParseAddr(strings.TrimSpace(v.text))
		switch {
		case v4 || v6:
			return yes
		case err1 != nil && err2 != nil && strings.TrimSpace(v.text) != "":
			return unclear // no address range that can be read
		}
		return no
	}
	return v.is("0.0.0.0/0", "::/0")
}

// Annotations that give an Ingress a certificate without a tls section.
var certificateNotes = []string{"alb.ingress.kubernetes.io/certificate-arn", "networking.gke.io/managed-certificates", "networking.gke.io/pre-shared-certs",
	"ingress.gcp.kubernetes.io/pre-shared-cert", "traefik.ingress.kubernetes.io/router.tls", "route.openshift.io/termination"}

func ingressTLS(t *target) outcome {
	v := t.v.at("spec.tls")
	items, known := v.each()
	notes := t.v.at("metadata.annotations")
	if notes != nil && notes.kind != dict {
		return unknown(notes, "the annotations are filled in later")
	}
	// The load balancer of AWS opens the ports that stand here.
	if ports := notes.get("alb.ingress.kubernetes.io/listen-ports"); ports != nil {
		plain, secure := strings.Contains(ports.str(), `"HTTP"`), strings.Contains(ports.str(), `"HTTPS"`)
		switch {
		case ports.kind != scalar:
			return unknown(ports, "the ports are filled in later")
		case plain && (!secure || notes.get("alb.ingress.kubernetes.io/ssl-redirect") == nil):
			return fail(ports, "the load balancer also takes HTTP and does not send it on to HTTPS")
		case secure:
			return pass()
		}
	}
	if len(items) > 0 {
		return pass()
	}
	for _, key := range certificateNotes {
		switch note := notes.get(key); note.is("", "false") {
		case no:
			return pass()
		case unclear:
			return unknown(note, "the certificate is filled in later")
		}
	}
	if !known || notes != nil && notes.open {
		return unknown(t.v.get("spec"), "the tls section or the annotations are filled in later")
	}
	return fail(t.v.get("spec"), "there is no tls section")
}

func ingressSnippet(t *target) outcome {
	var r tally
	if notes := t.v.at("metadata.annotations"); notes != nil {
		for i, key := range notes.keys {
			if strings.HasPrefix(key, "nginx.ingress.kubernetes.io/") && strings.HasSuffix(key, "-snippet") {
				r.fail(&value{line: notes.lines[i]}, "uses %s", path.Base(key))
			}
		}
		if notes.kind != dict || notes.open {
			r.unknown(notes, "the annotations are filled in later")
		}
	}
	return r.result()
}

func openPolicy(t *target) outcome {
	var r tally
	rules, known := t.v.at("spec.ingress").each()
	for _, item := range rules {
		if item.kind == later || item.kind == dict && item.open {
			known = false
			continue
		}
		from, fromKnown := item.get("from").each()
		ports, portsKnown := item.get("ports").each()
		if len(ports) > 0 && !slices.ContainsFunc(ports, allPorts) {
			continue // one port for everybody is normal for a public service
		}
		open := len(from) == 0 && fromKnown
		var ranges []string
		for _, peer := range from {
			except, _ := peer.at("ipBlock.except").texts()
			if openRange(peer.at("ipBlock.cidr")) == yes && !awspolicy.OpenRanges(except) {
				open = true
			}
			if len(except) == 0 {
				ranges = append(ranges, peer.at("ipBlock.cidr").str())
			}
		}
		open = open || awspolicy.OpenRanges(ranges)
		switch {
		case open && portsKnown:
			r.fail(item, "a rule allows every sender on every port")
		case !fromKnown || !portsKnown:
			known = false
		}
	}
	if !known {
		r.unknown(t.v.at("spec.ingress"), "a rule is filled in later")
	}
	return r.result()
}

// allPorts says if an entry of a policy means every port of a protocol.
func allPorts(p *value) bool {
	if p.kind != dict || p.open {
		return false
	}
	if p.get("port") == nil {
		return true
	}
	from, a := p.get("port").number()
	to, b := p.get("endPort").number()
	return a == yes && b == yes && from <= 1024 && to >= 60_000
}

// missingPolicy is only for a running cluster. A policy can come from files that
// are not in this folder.
func missingPolicy(t *target) outcome {
	name := t.v.at("metadata.name").str()
	switch {
	case !t.scan.index.busy[name]:
		return outcome{}
	case t.scan.index.policies[name]:
		return pass()
	case t.scan.index.unread["NetworkPolicy"]:
		return outcome{} // one unknown result covers every namespace
	case t.scan.index.unread["APIGroup"]:
		return unknown(t.v, "no NetworkPolicy, but it was not read if this cluster has policies of another kind")
	case t.scan.index.plugins != "":
		return unknown(t.v, "no NetworkPolicy, but this cluster also has policies of %s, which are not read", t.scan.index.plugins)
	}
	return fail(t.v, "pods run here and there is no NetworkPolicy")
}

func namespaceStandard(t *target) outcome {
	labels := t.v.at("metadata.labels")
	v := labels.get("pod-security.kubernetes.io/enforce")
	switch v.is(baseline, restricted) {
	case yes:
		return pass()
	case unclear:
		return unknown(v, "the label is filled in later")
	case no:
		return fail(v, "pod-security.kubernetes.io/enforce is %s", shown(v))
	}
	return fail(labels, "the label pod-security.kubernetes.io/enforce is not set")
}

func secretFile(t *target) outcome {
	var r tally
	for _, part := range []string{"data", "stringData"} {
		data := t.v.get(part)
		if data == nil {
			continue
		}
		if data.kind != dict {
			r.unknown(data, "the values are filled in later")
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(data.fields)) {
			switch v := data.fields[key]; {
			case v.kind == scalar && strings.TrimSpace(v.text) != "" && !strings.HasPrefix(v.text, "$"):
				r.fail(v, "has the value of %s", key)
			case v.kind == later && strings.TrimSpace(v.text+v.suffix) != "" && !secretTemplate(v):
				r.unknown(v, "a part of %s is filled in later", key)
			}
		}
	}
	return r.result()
}

// secretTemplate is a value that is wholly made of placeholders, such as
// "{{ .Values.key | b64enc }}" with quotes inside.
func secretTemplate(v *value) bool { return strings.Trim(v.text+v.suffix, "\"' \n") == "" }
