package filecheck

import (
	"slices"
	"strings"
)

// This file finds the pods in an object.

type foundPod struct {
	v    *value
	name string // of a step, when one object has several pods
}

var podKinds = []string{"Deployment", "ReplicaSet", "ReplicationController", "DaemonSet", "StatefulSet", "Job"}

// pods finds the pods of every kind that starts some, also in kinds of add-ons that
// use the usual template. other is set for an object that seems to start programs in a
// form that is not known here.
func pods(kind string, v *value) (out []foundPod, other bool) {
	one := func(pod *value) []foundPod {
		if pod == nil {
			return nil
		}
		return []foundPod{{v: pod}}
	}
	switch kind {
	case "Pod":
		return one(v.get("spec")), false
	case "PodTemplate":
		return one(v.get("template", "spec")), false
	case "CronJob":
		return one(v.get("spec", "jobTemplate", "spec", "template", "spec")), false
	case "Workflow", "WorkflowTemplate", "ClusterWorkflowTemplate", "CronWorkflow":
		if strings.HasPrefix(v.get("apiVersion").str(), "argoproj.io/") {
			return workflow(v)
		}
	}
	if slices.Contains(podKinds, kind) {
		return one(v.get("spec", "template", "spec")), false
	}
	addOn := addOnGroup(v.get("apiVersion").str()) && kind != "CustomResourceDefinition"
	hints := false
	var look func(v *value, parent string)
	look = func(v *value, parent string) {
		for _, item := range v.items {
			look(item, "")
		}
		for _, key := range v.keys {
			item := v.fields[key]
			if item == nil {
				continue
			}
			if key == "spec" && (parent == "template" || strings.HasSuffix(parent, "Template")) && item.kind == dict &&
				(item.fields["containers"] != nil || item.fields["initContainers"] != nil) {
				out = append(out, foundPod{v: item})
				continue
			}
			hints = hints || item.kind != null && slices.Contains([]string{"securityContext", "podSecurityContext", "privileged", "hostNetwork", "hostPID", "hostIPC", "hostPath", "podSpecPatch"}, key) ||
				key == "steps" && item.kind == list
			look(item, key)
		}
	}
	look(v, "")
	return out, addOn && hints
}

// addOnGroup says if a kind comes from an add-on and not from Kubernetes itself.
func addOnGroup(version string) bool {
	group, _, _ := strings.Cut(version, "/")
	return strings.Contains(group, ".") && (!strings.HasSuffix(group, ".k8s.io") || strings.HasSuffix(group, ".x-k8s.io"))
}

// workflow reads the pods of Argo Workflows. Each template with a program is a pod
// with the settings of the whole workflow.
func workflow(v *value) (out []foundPod, other bool) {
	spec := v.get("spec")
	if v.get("kind").str() == "CronWorkflow" {
		spec = v.get("spec", "workflowSpec")
	}
	templates, known := spec.get("templates").each()
	other = !known || spec.get("podSpecPatch") != nil || spec.get("templateDefaults") != nil
	for _, t := range templates {
		if t.kind != dict {
			other = true
			continue
		}
		pod := &value{kind: dict, line: t.line, end: t.end, open: t.open || spec.open, fields: map[string]*value{}}
		put := func(key string, item *value, line int) {
			if item == nil {
				return
			}
			if old := pod.fields[key]; old == nil {
				pod.keys, pod.lines = append(pod.keys, key), append(pod.lines, line)
			} else if old.kind == list && item.kind == list {
				both := *old
				both.items = append(slices.Clone(old.items), item.items...)
				item = &both
			} else if old.kind == later {
				item = old
			}
			pod.fields[key] = item
		}
		for _, from := range []*value{spec, t} {
			for _, key := range []string{"hostNetwork", "hostPID", "hostIPC", "hostUsers", "securityContext", "volumes", "serviceAccountName", "automountServiceAccountToken"} {
				put(key, from.get(key), from.line)
			}
		}
		put("initContainers", t.get("initContainers"), t.line)
		for _, key := range []string{"container", "script"} {
			if c := t.get(key); c != nil {
				put("containers", &value{kind: list, line: c.line, end: c.end, items: []*value{c}}, c.line)
			}
		}
		put("containers", t.get("containerSet", "containers"), t.line)
		put("containers", t.get("sidecars"), t.line)
		other = other || t.get("podSpecPatch") != nil || t.get("resource") != nil || t.get("plugin") != nil
		if pod.fields["containers"] != nil || pod.fields["initContainers"] != nil {
			out = append(out, foundPod{pod, shown(t.get("name"))})
		}
	}
	return out, other
}
