package collect

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// The audit log of a Kubernetes API server, as in
// https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/

const maxClusterList = 500 // subjects, containers or kinds of access in one object

func isClusterAudit(raw record) bool {
	_, hasVerb := raw["verb"].(string)
	version, _ := raw["apiVersion"].(string)
	return raw["kind"] == "Event" && hasVerb || strings.HasPrefix(version, "audit.k8s.io/") && hasVerb
}

// longCalls remembers calls whose start was sent, because a session in a
// container writes one record when it starts and another when it ends.
type longCalls struct {
	once sync.Once
	sent *lru.Cache[string, struct{}]
}

// seen reports a record that says nothing new about its call.
func (l *longCalls) seen(raw record) bool {
	if !isClusterAudit(raw) {
		return false
	}
	l.once.Do(func() { l.sent, _ = lru.New[string, struct{}](4096) })
	// The caller can choose the auditID, so it alone does not name a call.
	key := strings.Join([]string{raw.text("auditID"), raw.text("verb"), raw.text("requestURI"), raw.at("user").text("username")}, "\x00")
	switch raw.text("stage") {
	case "RequestReceived": // the answer follows in a record of its own
		return true
	case "ResponseStarted":
		l.sent.Add(key, struct{}{})
	case "ResponseComplete":
		return l.sent.Remove(key)
	}
	return false
}

var (
	rbacKinds     = []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"}
	workloadKinds = []string{"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs", "podtemplates", "persistentvolumes"}
	secretKinds   = []string{"secrets", "configmaps", "tokenreviews"}
)

// hideClusterSecrets takes values out of a record that no check needs: the
// contents of secrets, the environment of containers, and command lines.
func hideClusterSecrets(raw record) (changed bool) {
	if isGoogle(raw) && raw.at("protoPayload").text("serviceName") == "k8s.io" {
		object := raw.at("protoPayload")
		_, kind, _, _ := gkeObject(object.text("resourceName"))
		hideBodies(object, kind, "request", "response")
		if labels := raw.at("labels"); labels["command.gke.io/command"] != nil {
			labels["command.gke.io/command"], _, _ = strings.Cut(labels.text("command.gke.io/command"), " ")
		}
		return true
	}
	if !isClusterAudit(raw) {
		return false
	}
	object := raw.at("objectRef")
	kind := object.text("resource")
	if object.text("subresource") == "token" {
		kind = "secrets"
	}
	hideBodies(raw, kind, "requestObject", "responseObject")
	uri, _ := raw["requestURI"].(string)
	if path, query, ok := strings.Cut(uri, "?"); ok {
		values, err := url.ParseQuery(query)
		if err != nil {
			raw["requestURI"] = path
			return true
		}
		for name, value := range values {
			if name == "command" && len(value) > 1 {
				values[name] = []string{value[0], "..."}
			} else if lower := strings.ToLower(name); strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") {
				values[name] = []string{"..."}
			}
		}
		raw["requestURI"] = path + "?" + values.Encode()
	}
	return true
}

func hideBodies(raw record, kind string, names ...string) {
	for _, name := range names {
		switch body := raw[name]; {
		case body == nil:
		case slices.Contains(secretKinds, kind):
			delete(raw, name)
		case slices.Contains(rbacKinds, kind) || slices.Contains(workloadKinds, kind):
			hideValues(body)
		default:
			raw[name] = core.RedactSecrets(body)
		}
	}
}

func hideValues(value any) {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			hideValues(item)
		}
	case map[string]any:
		if path, ok := v["path"].(string); ok && v["op"] != nil { // one step of a JSON patch
			if strings.Contains(path, "/env") || strings.Contains(path, "/args") || strings.Contains(path, "/command/") || strings.Contains(path, "/annotations") {
				v["value"] = "..."
			}
		}
		for name, item := range v {
			list, isList := item.([]any)
			switch {
			case name == "env" && isList:
				for _, entry := range list {
					if entry, ok := entry.(map[string]any); ok && entry["value"] != nil {
						entry["value"] = "..."
					}
				}
			case (name == "args" || name == "command") && isList && len(list) > 0:
				v[name] = []any{"..."}
				if name == "command" {
					v[name] = []any{list[0], "..."}[:min(len(list), 2)]
				}
			case name == "annotations":
				if notes, ok := item.(map[string]any); ok {
					delete(notes, "kubectl.kubernetes.io/last-applied-configuration")
				}
			default:
				hideValues(item)
			}
		}
	}
}

// clusterObject is what the checks need to know about an object or a patch.
type clusterObject struct {
	rules, subjects []any
	role            record // roleRef
	access          []string
	containers      []string // image|first word of the command
	mounts          []string // where folders appear inside the containers
	hooks           bool
	owner           string
	mirror          bool
	paths           map[string]string // volumes that are folders of the computer
	writable        map[string]bool
	openIngress     bool
	cut             bool
}

func addText(list *[]string, text string, cut *bool) {
	if slices.Contains(*list, text) {
		return
	}
	if len(*list) >= maxClusterList {
		*cut = true
		return
	}
	*list = append(*list, text)
}

func readClusterObject(body any) *clusterObject {
	o := &clusterObject{paths: map[string]string{}, writable: map[string]bool{}}
	if text, ok := body.(string); ok { // some shippers store the object as text
		if json.Unmarshal([]byte(text), &body) != nil {
			return nil
		}
	}
	switch v := body.(type) {
	case map[string]any:
		o.scan(v)
	case []any: // a JSON patch
		for _, step := range v {
			step, _ := step.(map[string]any)
			path, _ := step["path"].(string)
			if path == "" || step["op"] == "remove" || step["op"] == "test" {
				continue
			}
			names := strings.Split(path, "/")
			value := step["value"]
			for len(names) > 1 && (names[len(names)-1] == "-" || strings.Trim(names[len(names)-1], "0123456789") == "") {
				names, value = names[:len(names)-1], []any{value}
			}
			o.scan(map[string]any{names[len(names)-1]: value})
		}
	default:
		return nil
	}
	for volume, path := range o.paths {
		mode := " (read only)"
		if writable, mounted := o.writable[volume]; writable || !mounted {
			mode = ""
		}
		addText(&o.access, "folder "+path+mode, &o.cut)
	}
	slices.Sort(o.access)
	return o
}

func (o *clusterObject) scan(object map[string]any) {
	for name, value := range object {
		list, _ := value.([]any)
		fields, _ := value.(map[string]any)
		switch name {
		case "privileged", "hostNetwork", "hostPID", "hostIPC", "hostProcess":
			if value == true {
				addText(&o.access, name, &o.cut)
			}
		case "capabilities":
			added, _ := fields["add"].([]any)
			for _, right := range added {
				if right, ok := right.(string); ok {
					addText(&o.access, "right "+strings.TrimPrefix(strings.ToUpper(right), "CAP_"), &o.cut)
				}
			}
		case "volumes":
			for _, entry := range list {
				volume, _ := entry.(map[string]any)
				if path := record(volume).at("hostPath").text("path"); path != "" {
					o.paths[record(volume).text("name")] = path
				}
			}
		case "hostPath", "local": // of a persistent volume
			if path := record(fields).text("path"); path != "" {
				o.paths[" "+path] = path
			}
		case "volumeMounts":
			for _, entry := range list {
				mount, _ := entry.(map[string]any)
				name := record(mount).text("name")
				o.writable[name] = o.writable[name] || mount["readOnly"] != true
				addText(&o.mounts, record(mount).text("mountPath"), &o.cut)
			}
		case "containers", "initContainers", "ephemeralContainers":
			for _, entry := range list {
				container, _ := entry.(map[string]any)
				image, program := record(container).text("image"), ""
				if command, _ := container["command"].([]any); len(command) > 0 {
					program, _ = command[0].(string)
				} else if args, _ := container["args"].([]any); len(args) > 0 {
					program = "(arguments)" // an image without an entry point runs the first of them
				}
				if image != "" {
					addText(&o.containers, image+"|"+program, &o.cut)
				}
				o.hooks = o.hooks || container["lifecycle"] != nil
				for _, probe := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
					o.hooks = o.hooks || record(container).at(probe)["exec"] != nil
				}
				o.scan(container)
			}
		case "rules":
			o.rules = append(o.rules, list...)
		case "subjects":
			o.subjects = append(o.subjects, list...)
		case "roleRef":
			o.role = fields
		case "metadata":
			if owners, _ := fields["ownerReferences"].([]any); len(owners) > 0 && o.owner == "" {
				owner, _ := owners[0].(map[string]any)
				o.owner = record(owner).text("kind") + "/" + record(owner).text("name")
			}
			notes := record(fields).at("annotations")
			o.mirror = o.mirror || notes["kubernetes.io/config.mirror"] != nil
		case "ingress":
			for _, entry := range list {
				if rule, ok := entry.(map[string]any); ok && letsEveryoneIn(rule) {
					o.openIngress = true
				}
			}
		default:
			if fields != nil {
				o.scan(fields)
			}
			for _, entry := range list {
				if entry, ok := entry.(map[string]any); ok {
					o.scan(entry)
				}
			}
		}
	}
}

// letsEveryoneIn reports a network rule without a limit on who or which port.
func letsEveryoneIn(rule map[string]any) bool {
	from, _ := rule["from"].([]any)
	if ports, _ := rule["ports"].([]any); len(ports) > 0 {
		return false
	}
	return len(from) == 0 || slices.ContainsFunc(from, func(entry any) bool {
		peer, _ := entry.(map[string]any)
		block := record(peer).at("ipBlock")
		return strings.HasSuffix(block.text("cidr"), "/0") && block["except"] == nil
	})
}

func subjectText(entry any) string {
	subject, _ := entry.(map[string]any)
	s := record(subject)
	if s.text("kind") == "ServiceAccount" {
		return "ServiceAccount:" + s.text("namespace") + "/" + s.text("name")
	}
	return s.text("kind") + ":" + s.text("name")
}

func (c *JSONLogCollector) buildK8sAuditEvent(raw map[string]interface{}) *core.SecurityEvent {
	r := record(raw)
	object, user := r.at("objectRef"), r.at("user")
	verb, kind, sub := strings.ToLower(r.text("verb")), object.text("resource"), object.text("subresource")
	path, query, _ := strings.Cut(r.text("requestURI"), "?")
	what := kind
	if sub != "" {
		what += "/" + sub
	}
	if kind == "" {
		what = path
	}
	summary := "k8s " + verb + " " + what
	if name := object.text("name"); name != "" {
		summary += " " + name
	}
	if ns := object.text("namespace"); ns != "" {
		summary += " in " + ns
	}
	event := core.NewSecurityEvent(c.tag, "audit_log", core.SeverityInfo, cutTo(summary, 1000))
	set := func(name, value string) {
		if value != "" {
			event.Details[name] = value
		}
	}
	event.Details["audit_record"] = true
	set("provider", "kubernetes")
	set("action", verb+" "+what)
	set("user", user.text("username"))
	set("groups", strings.Join(user.list("groups"), ","))
	set("impersonated_user", r.at("impersonatedUser").text("username"))
	set("namespace", object.text("namespace"))
	set("resource_type", kind)
	set("resource", object.text("name"))
	set("path", path)
	event.UserAgent = cutTo(r.text("userAgent"), 500)
	// A client can put any address before the last one.
	if addresses, _ := r["sourceIPs"].([]any); len(addresses) > 0 {
		last, _ := addresses[len(addresses)-1].(string)
		event.SourceIP = ipOnly(last)
		set("claimed_addresses", strings.Join(record{"a": addresses[:len(addresses)-1]}.list("a"), ","))
	}

	code, answered := r.at("responseStatus")["code"].(float64)
	refused := answered && code >= 400 || r.at("annotations").text("authorization.k8s.io/decision") == "forbid"
	if answered {
		set("status_code", strconv.Itoa(int(code)))
	}
	if refused {
		set("error_code", cutTo(cmp.Or(r.at("responseStatus").text("reason"), strconv.Itoa(int(code))), 100))
	}
	values, _ := url.ParseQuery(query)
	// A session ignores dryRun, so the word must not excuse one.
	trial := sub == "" && slices.Contains(values["dryRun"], "All")
	if trial {
		event.Details["dry_run"] = true
	}
	set("selector", cutTo(values.Get("labelSelector"), 200))

	changes := slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, verb)
	writes := changes && !strings.HasPrefix(verb, "delete")
	rbac, workload := slices.Contains(rbacKinds, kind), slices.Contains(workloadKinds, kind)
	group := object.text("apiGroup")
	switch {
	case refused || trial || !changes:
	case rbac && sub == "" && group == "rbac.authorization.k8s.io":
		event.Type = "k8s_rbac_change"
	case workload && writes && (sub == "" || sub == "ephemeralcontainers"):
		event.Type = "k8s_admission"
	case kind == "networkpolicies" && sub == "":
		event.Type = "k8s_network_policy"
	}
	certificate := kind == "certificatesigningrequests" && sub == "approval"
	if !(writes && (event.Type != "audit_log" || certificate)) {
		return event
	}
	event.Details["request_recorded"] = false
	o := readClusterObject(raw["requestObject"])
	if o == nil {
		// The answer shows the whole object, which is more than what was asked
		// for, but better than nothing.
		if o = readClusterObject(raw["responseObject"]); o == nil {
			return event
		}
	}
	event.Details["request_recorded"] = !o.cut
	if certificate {
		body, _ := raw["requestObject"].(map[string]any)
		if record(body).at("spec").text("request") == "" {
			body, _ = raw["responseObject"].(map[string]any)
		}
		set("signer", record(body).at("spec").text("signerName"))
		set("certificate_request", cutTo(record(body).at("spec").text("request"), 16<<10))
		return event
	}
	if rbac {
		role := o.role
		if role == nil {
			if answer := readClusterObject(raw["responseObject"]); answer != nil {
				role = answer.role
			}
		}
		if strings.HasSuffix(kind, "bindings") {
			set("role", role.text("name"))
			set("role_kind", role.text("kind"))
			if role == nil {
				event.Details["request_recorded"] = false
			}
		} else {
			set("role", object.text("name"))
		}
		if body, err := json.Marshal(o.rules); err == nil && len(body) <= maxCloudRequest {
			event.Details["rules"] = o.rules
		} else {
			event.Details["request_recorded"] = false
		}
		var subjects, verbs, resources []string
		for _, subject := range o.subjects {
			addText(&subjects, subjectText(subject), &o.cut)
		}
		for _, rule := range o.rules {
			rule, _ := rule.(map[string]any)
			for _, word := range record(rule).list("verbs") {
				addText(&verbs, word, &o.cut)
			}
			for _, word := range record(rule).list("resources") {
				addText(&resources, word, &o.cut)
			}
		}
		if o.cut {
			event.Details["request_recorded"] = false
		}
		set("subjects", strings.Join(subjects, "\n"))
		set("verbs", strings.Join(verbs, ","))
		set("resources", strings.Join(resources, ","))
		return event
	}
	for name, word := range map[string]string{"privileged": "privileged", "host_network": "hostNetwork", "host_pid": "hostPID"} {
		if slices.Contains(o.access, word) {
			set(name, "true")
		}
	}
	set("host_access", strings.Join(o.access, "\n"))
	set("containers", strings.Join(o.containers, "\n"))
	set("mounts", strings.Join(o.mounts, "\n"))
	set("owner", o.owner)
	if o.hooks {
		event.Details["hooks"] = true
	}
	if o.mirror {
		event.Details["static_pod"] = true
	}
	if o.openIngress && event.Type == "k8s_network_policy" {
		event.Details["open_ingress"] = true
	}
	return event
}

func cutTo(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[:limit], "")
}

// gkeObject reads "core/v1/namespaces/web/pods/a/exec", the way Google names an
// object of a cluster.
func gkeObject(name string) (group, kind, object, namespace string) {
	parts := strings.Split(name, "/")
	if len(parts) < 3 {
		return "", "", "", ""
	}
	group, parts = parts[0], parts[2:]
	if len(parts) > 2 && parts[0] == "namespaces" {
		namespace, parts = parts[1], parts[2:]
	}
	kind = parts[0]
	if len(parts) > 1 {
		object = strings.Join(parts[1:], "/")
	}
	return group, kind, object, namespace
}

// fromGKE writes the record of a cluster at Google in the form that Kubernetes
// uses itself, so that one set of checks reads both.
// https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging
func fromGKE(raw record) record {
	p := raw.at("protoPayload")
	method := p.text("methodName")
	verb := strings.ToLower(method[strings.LastIndexByte(method, '.')+1:])
	group, kind, name, namespace := gkeObject(p.text("resourceName"))
	name, sub, _ := strings.Cut(name, "/")
	sub, _, _ = strings.Cut(sub, "/")
	if group == "core" {
		group = ""
	}
	code := 200.0
	if failed, ok := p.at("status")["code"].(float64); ok && failed != 0 {
		code = 403
		if failed != 7 {
			code = 400
		}
	}
	uri := "/" + p.text("resourceName")
	if raw.at("labels").text("command.gke.io/dryRun") == "All" {
		uri += "?dryRun=All"
	}
	out := record{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": verb, "requestURI": uri,
		"user":           map[string]any{"username": p.at("authenticationInfo").text("principalEmail")},
		"userAgent":      p.at("requestMetadata").text("callerSuppliedUserAgent"),
		"sourceIPs":      []any{p.at("requestMetadata").text("callerIp")},
		"objectRef":      map[string]any{"resource": kind, "name": name, "namespace": namespace, "apiGroup": group, "subresource": sub},
		"responseStatus": map[string]any{"code": code},
	}
	for from, to := range map[string]string{"request": "requestObject", "response": "responseObject"} {
		if p[from] != nil {
			out[to] = p[from]
		}
	}
	return out
}
