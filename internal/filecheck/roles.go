package filecheck

import (
	"path"
	"slices"
	"strings"
)

var (
	roles    = []string{"Role", "ClusterRole"}
	bindings = []string{"RoleBinding", "ClusterRoleBinding"}
)

const rbacGroup = "rbac.authorization.k8s.io"

// rule is one rule of a role. Rules for the same resources are joined, because their
// verbs count together.
type rule struct {
	verbs, resources, groups, names []string
	at                              *value
}

func (r rule) verb(verbs ...string) bool   { return anyOf(r.verbs, append(verbs, "*")...) }
func (r rule) group(groups ...string) bool { return anyOf(r.groups, append(groups, "*")...) }

// on says if the rule reaches one of the resources.
func (r rule) on(resources ...string) bool {
	return slices.ContainsFunc(resources, func(what string) bool {
		_, sub, ok := strings.Cut(what, "/")
		return anyOf(r.resources, what, "*") || ok && slices.Contains(r.resources, "*/"+sub)
	})
}

// A judge says what is dangerous about a rule. It is not sure when that depends on
// something that the files do not show.
type judge func(t *target, r rule) (what string, sure bool)

func everything(_ *target, r rule) (string, bool) {
	all := slices.Contains(r.verbs, "*") || r.verb("get") && r.verb("create") && r.verb("delete") && r.verb("update", "patch")
	if !all || !slices.Contains(r.resources, "*") || len(r.names) > 0 || !r.group("") {
		return "", true
	}
	if !slices.Contains(r.verbs, "*") {
		return "all usual verbs on all resources", true
	}
	return "all verbs on all resources", true
}

// strongRole says if somebody who gets this role has all rights.
func (t *target) strongRole(name string) answer {
	if name == "cluster-admin" {
		return yes
	}
	if t.scan == nil {
		return unclear
	}
	key := t.namespace + "/" + name
	if a, ok := t.scan.strong[key]; ok {
		return a
	}
	a := t.judgeRole(name)
	t.scan.strong[key] = a
	return a
}

func (t *target) judgeRole(name string) answer {
	for _, kind := range roles {
		where := t.namespace
		if kind == "ClusterRole" {
			where = ""
		}
		o := t.scan.index.objects[kind+"/"+where+"/"+name]
		if o == nil {
			continue
		}
		switch (roleRules(everything)(&target{v: o.v, src: o.src})).status {
		case Fail:
			return yes
		case Pass:
			return no
		}
	}
	return unclear
}

// strongAccount says if this user, group or service account can do everything.
func strongAccount(name string) bool {
	return slices.Contains([]string{"system:masters", "kubeadm:cluster-admins", "kubernetes-admin", "kubernetes-super-admin", "system:admin", "system:kube-controller-manager"}, name) ||
		strings.HasPrefix(name, "system:serviceaccount:kube-system:")
}

func escalates(t *target, r rule) (string, bool) {
	if what, _ := everything(t, r); what != "" {
		return "", true
	}
	if r.group(rbacGroup) && r.on("roles", "clusterroles") && r.verb("escalate", "bind") {
		if len(r.names) == 0 {
			return "can change or bind any role", true
		}
		for _, name := range r.names {
			if t.strongRole(name) == yes {
				return "can hand out the role " + name, true
			}
		}
		if r.verb("escalate") {
			return "can give any right to the role " + r.names[0], false
		}
		for _, name := range r.names {
			if t.strongRole(name) == unclear {
				return "can hand out the role " + name + ", which is not in these files", false
			}
		}
	}
	if r.group("") && r.on("users", "groups", "serviceaccounts") && r.verb("impersonate") {
		strong := slices.IndexFunc(r.names, strongAccount)
		switch {
		case len(r.names) == 0:
			return "can act as any other account", true
		case strong >= 0:
			return "can act as " + r.names[strong], true
		case slices.Contains(r.verbs, "impersonate"):
			return "can act as " + r.names[0] + ", whose rights are not known here", false
		}
	}
	if r.group("") && r.on("serviceaccounts/token") && r.verb("create") && len(r.names) == 0 {
		return "can make keys for any service account", true
	}
	// Who signs such a certificate can be any user, also one of system:masters.
	const client = "kubernetes.io/kube-apiserver-client"
	if r.group("certificates.k8s.io") && r.on("signers") && r.verb("approve", "sign") && (len(r.names) == 0 || anyOf(r.names, client, "kubernetes.io/*")) {
		return "can approve a certificate for any account", true
	}
	return "", true
}

func readsSecrets(t *target, r rule) (string, bool) {
	if what, _ := everything(t, r); what == "" && r.group("") && r.on("secrets") && r.verb("get", "list", "watch") && len(r.names) == 0 {
		return "can read all secrets", true
	}
	return "", true
}

func runsCommands(t *target, r rule) (string, bool) {
	if what, _ := everything(t, r); what == "" && r.group("") && r.verb("create", "get") {
		for _, what := range []string{"pods/exec", "pods/attach", "nodes/proxy"} {
			if slices.Contains(r.resources, what) || slices.Contains(r.resources, "*/"+path.Base(what)) {
				return "has " + what, true
			}
		}
	}
	return "", true
}

// joined puts together the rules with the same groups, resources and names.
func joined(rules []rule) (out []rule) {
	at := map[string]int{}
	for _, r := range rules {
		var key strings.Builder
		for _, part := range [][]string{r.groups, r.resources, r.names} {
			part = slices.Compact(slices.Sorted(slices.Values(part)))
			key.WriteString(strings.Join(part, "\x00") + "\x01")
		}
		if i, ok := at[key.String()]; ok {
			out[i].verbs = append(out[i].verbs, r.verbs...)
			continue
		}
		at[key.String()] = len(out)
		r.verbs = slices.Clone(r.verbs)
		out = append(out, r)
	}
	return out
}

func roleRules(bad judge) func(*target) outcome {
	return func(t *target) outcome {
		var r tally
		list := t.v.get("rules")
		items, known := list.each()
		var rules []rule
		for _, item := range items {
			one := rule{at: item}
			ok := [4]bool{}
			one.verbs, ok[0] = item.get("verbs").texts()
			one.resources, ok[1] = item.get("resources").texts()
			one.groups, ok[2] = item.get("apiGroups").texts()
			one.names, ok[3] = item.get("resourceNames").texts()
			if !ok[3] && len(one.names) == 0 {
				one.names = []string{"..."} // some name, which is filled in later
			}
			if slices.Contains(one.names, "") {
				one.names = nil // the name of a call for the whole list
			}
			rules = append(rules, one)
			known = known && !slices.Contains(ok[:], false)
		}
		for _, one := range joined(rules) {
			switch what, sure := bad(t, one); {
			case what == "":
			case sure:
				r.fail(one.at, "%s", what)
			default:
				r.unknown(one.at, "%s", what)
			}
		}
		if t.v.get("aggregationRule") != nil && t.src != nil {
			r.unknown(t.v, "the cluster fills this role from other roles")
		}
		if !known {
			r.unknown(list, "a part of the rules is filled in later")
		}
		return r.result()
	}
}
