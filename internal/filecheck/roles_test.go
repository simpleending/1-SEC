package filecheck

import (
	"strings"
	"testing"
)

func TestStrongRoles(t *testing.T) {
	const all, up, secrets = "k8s-rbac-everything", "k8s-rbac-escalate", "k8s-rbac-secrets"
	rbac := "apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], "
	custom := "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: other}\nrules:\n- "
	for name, s := range map[string]sample{
		"bind of cluster-admin":    {up, Fail, role("ClusterRole", "{"+rbac+"verbs: [bind], resourceNames: [cluster-admin]}")},
		"bind of an unknown role":  {up, Unknown, role("ClusterRole", "{"+rbac+"verbs: [bind], resourceNames: [other]}")},
		"bind of a small role":     {up, Pass, role("ClusterRole", "{"+rbac+"verbs: [bind], resourceNames: [other]}") + custom + "{apiGroups: [''], resources: [pods], verbs: [get]}\n"},
		"bind of an own admin":     {up, Fail, role("ClusterRole", "{"+rbac+"verbs: [bind], resourceNames: [other]}") + custom + "{apiGroups: ['*'], resources: ['*'], verbs: ['*']}\n"},
		"escalate of one role":     {up, Unknown, role("ClusterRole", "{"+rbac+"verbs: [escalate], resourceNames: [other]}")},
		"acts as the masters":      {up, Fail, role("ClusterRole", "{apiGroups: [''], resources: [groups], verbs: [impersonate], resourceNames: ['system:masters']}")},
		"acts as a system account": {up, Fail, role("ClusterRole", "{apiGroups: [''], resources: [users], verbs: [impersonate], resourceNames: ['system:serviceaccount:kube-system:x']}")},
		"acts as one person":       {up, Unknown, role("ClusterRole", "{apiGroups: [''], resources: [users], verbs: [impersonate], resourceNames: [ann]}")},
		"all verbs on accounts":    {up, Fail, role("ClusterRole", "{apiGroups: [''], resources: [pods, serviceaccounts], verbs: ['*']}")},
		"usual verbs on accounts":  {up, Pass, role("ClusterRole", "{apiGroups: [''], resources: [pods, serviceaccounts], verbs: [get, list, create, delete]}")},
		"all verbs, one account":   {up, Pass, role("ClusterRole", "{apiGroups: [''], resources: [serviceaccounts], verbs: ['*'], resourceNames: [one]}")},
		"token through a star":     {up, Fail, role("ClusterRole", "{apiGroups: [''], resources: ['*/token'], verbs: [create]}")},
		"token of one account":     {up, Pass, role("Role", "{apiGroups: [''], resources: [serviceaccounts/token], verbs: [create], resourceNames: [one]}")},
		"approves certificates":    {up, Fail, role("ClusterRole", "{apiGroups: [certificates.k8s.io], resources: [signers], verbs: [approve]}")},
		"approves node servers":    {up, Pass, role("ClusterRole", "{apiGroups: [certificates.k8s.io], resources: [signers], verbs: [approve], resourceNames: [kubernetes.io/kubelet-serving]}")},
		"verbs written out":        {all, Fail, role("ClusterRole", "{apiGroups: ['*'], resources: ['*'], verbs: [get, list, watch, create, update, patch, delete]}")},
		"verbs in two rules":       {all, Fail, role("ClusterRole", "{apiGroups: ['*'], resources: ['*'], verbs: [get, list, watch]}\n- {apiGroups: ['*'], resources: ['*'], verbs: [create, patch, delete]}")},
		"only reads":               {all, Pass, role("ClusterRole", "{apiGroups: ['*'], resources: ['*'], verbs: [get, list, watch]}")},
		"all of one add-on":        {all, Pass, role("ClusterRole", "{apiGroups: [example.com], resources: ['*'], verbs: ['*']}")},
		"all of the main group":    {all, Fail, role("ClusterRole", "{apiGroups: [''], resources: ['*'], verbs: ['*']}")},
		"name of the whole list":   {secrets, Fail, role("ClusterRole", "{apiGroups: [''], resources: [secrets], resourceNames: [''], verbs: [list]}")},
	} {
		if got := status(t, "a.yaml", s.text, s.check); got != s.want {
			t.Errorf("%s: %s is %s, want %s", name, s.check, got, s.want)
		}
	}
}

func TestIngressCertificates(t *testing.T) {
	for notes, want := range map[string]string{
		"networking.gke.io/managed-certificates: cert":                                                                                  Pass,
		"ingress.gcp.kubernetes.io/pre-shared-cert: cert":                                                                               Pass,
		`alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS":443}]'`:                                                                     Pass,
		`alb.ingress.kubernetes.io/listen-ports: '[{"HTTP":80}, {"HTTPS":443}]'`:                                                        Fail,
		`alb.ingress.kubernetes.io/listen-ports: '[{"HTTP":80}]'`:                                                                       Fail,
		"alb.ingress.kubernetes.io/listen-ports: '[{\"HTTP\":80}, {\"HTTPS\":443}]'\n    alb.ingress.kubernetes.io/ssl-redirect: '443'": Pass,
		"alb.ingress.kubernetes.io/listen-ports: '{{ .Values.ports }}'":                                                                 Unknown,
		"networking.gke.io/managed-certificates: ''":                                                                                    Fail,
		"traefik.ingress.kubernetes.io/router.tls: 'false'":                                                                             Fail,
		"kubernetes.io/ingress.class: gce":                                                                                              Fail,
	} {
		text := objectWith("networking.k8s.io/v1", "Ingress", "metadata:\n  name: i\n  annotations:\n    "+notes+"\nspec: {rules: [{host: a.example}]}")
		if got := status(t, "a.yaml", text, "k8s-ingress-no-tls"); got != want {
			t.Errorf("%s: %s, want %s", notes, got, want)
		}
	}
}

func TestPodsOfAddOns(t *testing.T) {
	bad := "{name: a, image: 'x:1', securityContext: {privileged: true}}"
	for name, text := range map[string]string{
		"first containers only": "apiVersion: example.com/v1\nkind: Foo\nmetadata: {name: p}\nspec: {template: {spec: {initContainers: [" + bad + "]}}}\n",
		"deeper template":       "apiVersion: example.com/v1\nkind: Foo\nmetadata: {name: p}\nspec: {workers: [{template: {spec: {containers: [" + bad + "]}}}]}\n",
		"workflow":              "apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nmetadata: {name: p}\nspec:\n  templates:\n  - {name: s, container: " + bad + "}\n",
		"script":                "apiVersion: argoproj.io/v1alpha1\nkind: WorkflowTemplate\nmetadata: {name: p}\nspec:\n  templates:\n  - {name: s, script: " + bad + "}\n",
		"sidecar":               "apiVersion: argoproj.io/v1alpha1\nkind: ClusterWorkflowTemplate\nmetadata: {name: p}\nspec:\n  templates:\n  - {name: s, container: {image: 'a:1'}, sidecars: [" + bad + "]}\n",
		"planned workflow":      "apiVersion: argoproj.io/v1alpha1\nkind: CronWorkflow\nmetadata: {name: p}\nspec:\n  workflowSpec:\n    templates:\n    - {name: s, containerSet: {containers: [" + bad + "]}}\n",
		"OpenShift template":    "apiVersion: template.openshift.io/v1\nkind: Template\nobjects:\n- {apiVersion: v1, kind: Pod, metadata: {name: p}, spec: {containers: [" + bad + "]}}\n",
		"keys of a plan":        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nformat_version: '1'\nresource_changes: []\nspec: {containers: [" + bad + "]}\n",
		"keys of a template":    "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nAWSTemplateFormatVersion: '2010-09-09'\nResources: {}\nspec: {containers: [" + bad + "]}\n",
	} {
		if got := status(t, "a.yaml", text, "k8s-privileged"); got != Fail {
			t.Errorf("%s: %s", name, got)
		}
	}
	both := "apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nmetadata: {name: p}\nspec:\n  hostNetwork: true\n  volumes: [{name: a, hostPath: {path: /}}]\n  templates:\n  - {name: s, volumes: [{name: b, emptyDir: {}}], container: {image: 'a:1'}}\n"
	if status(t, "a.yaml", both, "k8s-host-network") != Fail || status(t, "a.yaml", both, "k8s-host-path-sensitive") != Fail {
		t.Error("the settings of the whole workflow were not used")
	}
	// What is not understood is named.
	for name, text := range map[string]string{
		"patch":      "apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nmetadata: {name: p}\nspec:\n  podSpecPatch: 'hostPID: true'\n  templates: [{name: s, container: {image: 'a:1'}}]\n",
		"other form": "apiVersion: tekton.dev/v1\nkind: Task\nmetadata: {name: p}\nspec:\n  steps: [" + bad + "]\n",
	} {
		r, _ := Stream(strings.NewReader(text), "a.yaml")
		if len(r.Notes) != 1 || !strings.Contains(r.Notes[0].Text, "is not checked") {
			t.Errorf("%s: %+v", name, r.Notes)
		}
	}
	plan := strings.Replace(plan("aws_s3_bucket_acl", `{"acl":"public-read"}`, ""), "{", `{"apiVersion":"v1","kind":"ConfigMap",`, 1)
	if got := status(t, "plan.json", plan, "aws-s3-public-acl"); got != Fail {
		t.Errorf("a plan with the keys of a manifest: %s", got)
	}
}

func TestSecretInArguments(t *testing.T) {
	for args, want := range map[string]string{
		"['--password=hunter2']": Fail, "['--db-password', 'hunter2']": Fail, "['--password=$(DB_PASSWORD)', '--verbose']": Pass,
		"['--token-file', '/run/a']": Pass, "['--password', '--other']": Pass, "['sh', '-c', 'git clone https://bob:hunter2@git.corp.example/r']": Fail,
	} {
		if got := status(t, "a.yaml", podWith("containers:\n- {name: a, image: 'a:1', args: "+args+"}"), "k8s-secret-in-env"); got != want {
			t.Errorf("%s: %s, want %s", args, got, want)
		}
	}
}
