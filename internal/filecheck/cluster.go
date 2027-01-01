package filecheck

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Cluster collects the objects of a running cluster, and checks them as if they
// stood in files.
type Cluster struct {
	s      *scan
	unread []unreadKind
}

type unreadKind struct{ kind, why string }

// order puts an owner before what it starts, so that a pod is only named when it
// differs from its owner.
var order = []string{"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "ReplicationController", "CronJob", "Job", "Pod"}

// depends lists the other kinds that a check needs.
var depends = map[string][]string{
	"k8s-network-policy-missing": {"Pod", "NetworkPolicy", "APIGroup"},
	"k8s-default-account-token":  {"ServiceAccount"},
}

var systemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease"}

func NewCluster() *Cluster {
	c := &Cluster{s: newScan()}
	c.s.report.Cluster, c.s.index.unread = true, map[string]bool{}
	return c
}

// Add takes one page of a list call. It returns the key of the next page.
func (c *Cluster) Add(kind string, page []byte) (next string, err error) {
	docs, err := (&reader{}).readJSON(page)
	if err != nil {
		return "", errors.New("the answer is no readable JSON")
	}
	if len(docs) != 1 || docs[0].get("kind").str() != kind+"List" {
		return "", fmt.Errorf("the answer is no list of %s", kind)
	}
	items, _ := docs[0].get("items").each()
	for _, v := range items {
		if v.kind != dict {
			return "", fmt.Errorf("the answer is no list of %s", kind)
		}
		o := &object{v: v, kind: kind}
		phase := v.at("status.phase").str()
		delete(v.fields, "status")
		if meta := v.get("metadata"); meta != nil && meta.kind == dict {
			delete(meta.fields, "managedFields")
			if notes := meta.get("annotations"); notes != nil {
				delete(notes.fields, "kubectl.kubernetes.io/last-applied-configuration")
			}
		}
		if kind == "Pod" && (phase == "Succeeded" || phase == "Failed") {
			continue // its containers do not run
		}
		if c.s.keep(o); c.s.report.Dropped > 0 {
			return "", errors.New("there are more objects than one run can hold")
		}
		c.s.report.Read[kind]++
		if kind == "Pod" {
			c.s.index.busy[o.namespace] = true
		}
	}
	return docs[0].at("metadata.continue").str(), nil
}

// AddGroups takes the list of API groups, which shows network plugins with
// policies of their own kind.
func (c *Cluster) AddGroups(page []byte) error {
	docs, err := (&reader{}).readJSON(page)
	if err != nil || len(docs) != 1 || docs[0].get("kind").str() != "APIGroupList" {
		return errors.New("the answer is no list of API groups")
	}
	var found []string
	groups, _ := docs[0].get("groups").each()
	for _, g := range groups {
		switch name := g.get("name").str(); name {
		case "cilium.io", "crd.projectcalico.org", "projectcalico.org", "policy.networking.k8s.io", "k8s.ovn.org", "crd.antrea.io":
			found = append(found, name)
		}
	}
	c.s.index.plugins = strings.Join(found, ", ")
	return nil
}

// Unread says that a kind was not read, or not all of it.
func (c *Cluster) Unread(kind, what, why string) {
	c.unread = append(c.unread, unreadKind{kind, why})
	c.s.index.unread[kind] = true
	c.s.note("", 0, true, "%s: %s", what, why)
}

// Report checks everything.
func (c *Cluster) Report() *Report {
	s := c.s
	s.end = time.Now().Add(maxTime) // reading the cluster has its own limit
	byUID := map[string]*object{}
	for _, o := range s.objects {
		if uid := o.v.at("metadata.uid").str(); uid != "" {
			byUID[uid] = o
		}
	}
	outside := c.usedOutside()
	kept := s.objects[:0:0]
	for _, o := range s.objects {
		root := o
		for range 3 { // pod, replica set, deployment
			next := byUID[root.controller()]
			if next == nil {
				break
			}
			root = next
		}
		if root != o && o.kind != "Pod" {
			continue // the owner has the settings, and old versions stay here as history
		}
		o.once = root.kind + "/" + root.namespace + "/" + root.name
		where := o.namespace
		if o.kind == "Namespace" {
			where = o.name
		}
		switch o.kind {
		case "ClusterRoleBinding", "RoleBinding": // those that a cluster comes with pass the checks
		case "ClusterRole":
			o.system = o.v.at("metadata.labels").get("kubernetes.io/bootstrapping").str() == "rbac-defaults" &&
				(o.name == "cluster-admin" ||
					roleRules(everything)(&target{v: o.v}).status == Pass &&
						(slices.Contains([]string{"admin", "edit", "view"}, o.name) || strings.HasPrefix(o.name, "system:") && !outside[o.name]))
		default:
			o.system = slices.Contains(systemNamespaces, where)
		}
		kept = append(kept, o)
	}
	slices.SortStableFunc(kept, func(a, b *object) int { return slices.Index(order, a.kind) - slices.Index(order, b.kind) })
	s.objects = kept
	c.unknownChecks()
	return s.finish()
}

// controller is the ID of the object that started this one.
func (o *object) controller() string {
	owners, _ := o.v.at("metadata.ownerReferences").each()
	for _, w := range owners {
		if w.get("controller").truth() == yes {
			return w.get("uid").str()
		}
	}
	return ""
}

// usedOutside finds the cluster roles that somebody outside the system has.
// Everybody who may make roles can give one a name and label like those of the
// system.
func (c *Cluster) usedOutside() map[string]bool {
	out := map[string]bool{}
	for _, o := range c.s.objects {
		if !slices.Contains(bindings, o.kind) || o.v.at("roleRef.kind").str() != "ClusterRole" {
			continue
		}
		subjects, _ := o.v.get("subjects").each()
		for _, who := range subjects {
			// With this name the API server of a kubeadm cluster calls its nodes.
			if o.kind == "ClusterRoleBinding" && o.v.at("roleRef.name").str() == "system:kubelet-api-admin" &&
				who.get("kind").str() == "User" && who.get("name").str() == "kube-apiserver-kubelet-client" {
				continue
			}
			if !partOfSystem(who.get("kind").str(), who.get("name").str(), who.get("namespace").str()) {
				out[o.v.at("roleRef.name").str()] = true
			}
		}
	}
	return out
}

func partOfSystem(kind, name, namespace string) bool {
	if kind != "ServiceAccount" {
		parts := strings.Split(name, ":")
		switch {
		case parts[0] == "kubeadm":
			return true
		case parts[0] != "system" || len(parts) < 2 || slices.Contains([]string{"anonymous", "unauthenticated", "authenticated"}, parts[1]):
			return false
		case parts[1] != "serviceaccount" && parts[1] != "serviceaccounts":
			return true
		case len(parts) < 3:
			return false
		}
		namespace = parts[2]
	}
	return slices.Contains(systemNamespaces, namespace)
}

// unknownChecks adds one unknown result for each check that did not see all it needs.
func (c *Cluster) unknownChecks() {
	pods := order
	for i := range c.s.checks {
		one := &c.s.checks[i]
		needs := slices.Concat(depends[one.id], one.on)
		if slices.Contains(one.on, "pod") || slices.Contains(one.on, "container") {
			needs = append(needs, pods...)
		}
		var missing parts
		for _, u := range c.unread {
			if slices.Contains(needs, u.kind) {
				missing.add(nil, "%s (%s)", []any{u.kind, u.why})
			}
		}
		if missing.seen != nil {
			c.s.add(one, &target{name: "all that was not read"}, outcome{status: Unknown, detail: "not fully read: " + missing.String()})
		}
	}
}
