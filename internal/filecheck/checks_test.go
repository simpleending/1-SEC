package filecheck

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// status runs the checks on one text and returns the worst result of one check,
// or "none" when it did not apply.
func status(t *testing.T, name, text, id string) string {
	t.Helper()
	r, err := Stream(strings.NewReader(text), name)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := r.Checks[id]
	switch {
	case !ok:
		return "none"
	case c.Fail > 0:
		return Fail
	case c.Unknown > 0:
		return Unknown
	case c.Skipped > 0:
		return Skipped
	}
	return Pass
}

func podWith(spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  " + strings.ReplaceAll(strings.TrimSpace(spec), "\n", "\n  ") + "\n"
}

func containerWith(settings string) string {
	return podWith("containers:\n- name: c\n  image: registry.example/app:1.2.3\n  " + strings.ReplaceAll(strings.TrimSpace(settings), "\n", "\n  "))
}

func objectWith(api, kind, rest string) string {
	return "apiVersion: " + api + "\nkind: " + kind + "\n" + rest + "\n"
}

const rbac = "rbac.authorization.k8s.io/v1"

func role(kind, rule string) string {
	return objectWith(rbac, kind, "metadata: {name: r}\nrules:\n- "+rule)
}

func binding(role, subject string) string {
	return objectWith(rbac, "ClusterRoleBinding", "metadata: {name: b}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "+role+"}\nsubjects:\n- "+subject)
}

func stack(resources string) string {
	return "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  Given: {Type: String, Default: 10.0.0.0/8}\nResources:\n  R:\n    " +
		strings.ReplaceAll(strings.TrimSpace(resources), "\n", "\n    ") + "\n"
}

// plan is a Terraform plan with one new resource.
func plan(kind, after, unknown string) string {
	if unknown == "" {
		unknown = "{}"
	}
	return fmt.Sprintf(`{"format_version":"1.2","resource_changes":[{"address":"%s.r","mode":"managed","type":"%s","name":"r","change":{"actions":["create"],"before":null,"after":%s,"after_unknown":%s}}]}`, kind, kind, after, unknown)
}

type sample struct{ check, want, text string }

var kubeSamples = []sample{
	{"k8s-privileged", Fail, containerWith("securityContext: {privileged: true}")},
	{"k8s-privileged", Fail, containerWith("securityContext: {privileged: yes}")},
	{"k8s-privileged", Fail, podWith("containers: [{name: a, image: 'a:1'}]\ninitContainers: [{name: i, image: 'i:1', securityContext: {privileged: true}}]")},
	{"k8s-privileged", Fail, podWith("containers: [{name: a, image: 'a:1'}]\nephemeralContainers: [{name: i, image: 'i:1', securityContext: {privileged: true}}]")},
	{"k8s-privileged", Pass, containerWith("securityContext: {privileged: false}")},
	{"k8s-privileged", Pass, containerWith("securityContext:")},
	{"k8s-privileged", Unknown, containerWith(`securityContext: {privileged: "{{ .Values.privileged }}"}`)},
	{"k8s-privileged", Unknown, containerWith("securityContext: {privileged: {{ .Values.privileged }}}")},
	{"k8s-privileged", Unknown, containerWith("securityContext: ${CONTEXT}")},
	{"k8s-privileged", Unknown, containerWith("securityContext: {privileged: false, privileged: true}")},
	{"k8s-host-pid", Fail, podWith("hostPID: true\ncontainers: []")},
	{"k8s-host-pid", Pass, podWith("containers: []")},
	{"k8s-host-ipc", Fail, podWith("hostIPC: on\ncontainers: []")},
	{"k8s-host-ipc", Pass, podWith("hostIPC: off\ncontainers: []")},
	{"k8s-host-network", Fail, podWith("hostNetwork: true\ncontainers: []")},
	{"k8s-host-network", Pass, podWith("hostNetwork: false\ncontainers: []")},
	{"k8s-host-cgroup", Fail, containerWith("hostCgroupNamespace: true")},
	{"k8s-host-cgroup", Pass, containerWith("tty: false")},
	{"k8s-host-process", Fail, podWith("securityContext: {windowsOptions: {hostProcess: true}}\ncontainers: []")},
	{"k8s-host-process", Pass, containerWith("securityContext: {windowsOptions: {runAsUserName: app}}")},
	{"k8s-capabilities-added", Fail, containerWith("securityContext: {capabilities: {add: [CHOWN, SYS_ADMIN]}}")},
	{"k8s-capabilities-added", Fail, containerWith("securityContext: {capabilities: {add: [ALL]}}")},
	{"k8s-capabilities-added", Pass, containerWith("securityContext: {capabilities: {add: [NET_BIND_SERVICE, CHOWN]}}")},
	{"k8s-capabilities-added", Unknown, containerWith(`securityContext: {capabilities: {add: ["${CAP}"]}}`)},
	{"k8s-host-path-sensitive", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /var/run/docker.sock}}]")},
	{"k8s-host-path-sensitive", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /data/../etc}}]")},
	{"k8s-host-path-sensitive", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /}}]")},
	{"k8s-host-path-sensitive", Pass, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /etc/localtime}}]")},
	{"k8s-host-path-sensitive", Pass, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /var/lib/dockerfiles}}]")},
	{"k8s-host-path-sensitive", Unknown, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: '${DIR}'}}]")},
	{"k8s-host-path-sensitive", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: '/etc/${DIR}'}}]")},
	{"k8s-host-path", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: /data}}]")},
	{"k8s-host-path", Fail, podWith("containers: []\nvolumes: [{name: v, hostPath: {path: '${DIR}'}}]")},
	{"k8s-host-path", Pass, podWith("containers: []\nvolumes: [{name: v, emptyDir: {}}]")},
	{"k8s-host-port", Fail, containerWith("ports: [{containerPort: 80, hostPort: 80}]")},
	{"k8s-host-port", Pass, containerWith("ports: [{containerPort: 80, hostPort: 0}, {containerPort: 81}]")},
	{"k8s-probe-host", Fail, containerWith("livenessProbe: {httpGet: {host: 169.254.169.254, port: 80}}")},
	{"k8s-probe-host", Pass, containerWith("livenessProbe: {httpGet: {path: /healthz, port: 80}}")},
	{"k8s-apparmor-off", Fail, containerWith("securityContext: {appArmorProfile: {type: Unconfined}}")},
	{"k8s-apparmor-off", Fail, objectWith("v1", "Pod", "metadata: {name: p, annotations: {container.apparmor.security.beta.kubernetes.io/c: unconfined}}\nspec: {containers: []}")},
	{"k8s-apparmor-off", Pass, objectWith("v1", "Pod", "metadata: {name: p, annotations: {container.apparmor.security.beta.kubernetes.io/c: localhost/web}}\nspec: {containers: []}")},
	{"k8s-selinux", Fail, containerWith("securityContext: {seLinuxOptions: {type: spc_t}}")},
	{"k8s-selinux", Fail, podWith("securityContext: {seLinuxOptions: {user: system_u}}\ncontainers: []")},
	{"k8s-selinux", Pass, containerWith("securityContext: {seLinuxOptions: {type: container_t, level: 's0:c1,c2'}}")},
	{"k8s-proc-mount", Fail, containerWith("securityContext: {procMount: Unmasked}")},
	{"k8s-proc-mount", Pass, containerWith("securityContext: {procMount: Default}")},
	{"k8s-seccomp-off", Fail, podWith("securityContext: {seccompProfile: {type: Unconfined}}\ncontainers: []")},
	{"k8s-seccomp-off", Pass, containerWith("securityContext: {seccompProfile: {type: RuntimeDefault}}")},
	{"k8s-sysctls", Fail, podWith("securityContext: {sysctls: [{name: kernel.msgmax, value: '1'}]}\ncontainers: []")},
	{"k8s-sysctls", Pass, podWith("securityContext: {sysctls: [{name: net.ipv4.tcp_syncookies, value: '1'}]}\ncontainers: []")},
	{"k8s-seccomp-default", Fail, containerWith("tty: false")},
	{"k8s-seccomp-default", Pass, podWith("securityContext: {seccompProfile: {type: RuntimeDefault}}\ncontainers: [{name: c, image: 'a:1'}]")},
	{"k8s-seccomp-default", "none", podWith("os: {name: windows}\ncontainers: [{name: c, image: 'a:1'}]")},
	{"k8s-privilege-escalation", Fail, containerWith("tty: false")},
	{"k8s-privilege-escalation", Pass, containerWith("securityContext: {allowPrivilegeEscalation: false}")},
	{"k8s-privilege-escalation", "none", containerWith("securityContext: {privileged: true}")},
	{"k8s-run-as-non-root", Fail, containerWith("securityContext: {runAsUser: 1000}")},
	{"k8s-run-as-non-root", Fail, podWith("securityContext: {runAsNonRoot: true}\ncontainers: [{name: c, image: 'a:1', securityContext: {runAsNonRoot: false}}]")},
	{"k8s-run-as-non-root", Fail, podWith("securityContext: {runAsNonRoot: false}\ncontainers: [{name: c, image: 'a:1', securityContext: {runAsNonRoot: true}}]")},
	{"k8s-run-as-non-root", Pass, podWith("securityContext: {runAsNonRoot: true}\ncontainers: [{name: c, image: 'a:1'}]")},
	{"k8s-run-as-root", Pass, podWith("hostUsers: false\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-run-as-root", Fail, podWith("hostUsers: true\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-run-as-root", Unknown, podWith("hostUsers: '{{ .Values.users }}'\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-run-as-non-root", Pass, podWith("hostUsers: false\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-run-as-non-root", Fail, podWith("hostUsers: true\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-run-as-non-root", Unknown, podWith("hostUsers: '{{ .Values.users }}'\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount", Pass, podWith("hostUsers: false\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount", Fail, podWith("hostUsers: true\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount", Unknown, podWith("hostUsers: '{{ .Values.users }}'\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount-own-users", Fail, podWith("hostUsers: false\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount-own-users", "none", podWith("hostUsers: true\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount-own-users", "none", podWith("hostUsers: '{{ .Values.users }}'\ncontainers: [{name: c, image: 'a:1', securityContext: {procMount: Unmasked, runAsUser: 0}}]")},
	{"k8s-proc-mount-own-users", Pass, podWith("hostUsers: false\ncontainers: [{name: c}]")},
	{"k8s-run-as-root", Fail, podWith("securityContext: {runAsUser: 0}\ncontainers: []")},
	{"k8s-run-as-root", Fail, containerWith("securityContext: {runAsUser: 0x0}")},
	{"k8s-run-as-root", Pass, containerWith("securityContext: {runAsUser: 10001}")},
	{"k8s-capabilities-kept", Fail, containerWith("securityContext: {capabilities: {drop: [NET_RAW]}}")},
	{"k8s-capabilities-kept", Fail, containerWith("securityContext: {capabilities: {drop: [ALL], add: [CHOWN]}}")},
	{"k8s-capabilities-kept", Pass, containerWith("securityContext: {capabilities: {drop: [ALL], add: [NET_BIND_SERVICE]}}")},
	{"k8s-volume-types", Fail, podWith("containers: []\nvolumes: [{name: v, nfs: {server: a, path: /b}}]")},
	{"k8s-volume-types", Pass, podWith("containers: []\nvolumes: [{name: v, persistentVolumeClaim: {claimName: a}}, {name: w}]")},
	{"k8s-read-only-root", Fail, containerWith("securityContext: {readOnlyRootFilesystem: false}")},
	{"k8s-read-only-root", Pass, containerWith("securityContext: {readOnlyRootFilesystem: true}")},
	{"k8s-memory-limit", Fail, containerWith("resources: {limits: {cpu: 1}}")},
	{"k8s-memory-limit", Pass, containerWith("resources: {limits: {memory: 64Mi}}")},
	{"k8s-memory-limit", Unknown, containerWith("resources: {limits: '{{ .Values.limits }}'}")},
	{"k8s-image-latest", Fail, podWith("containers: [{name: c, image: 'registry.example:5000/app'}]")},
	{"k8s-image-latest", Fail, podWith("containers: [{name: c, image: 'app:latest'}]")},
	{"k8s-image-latest", Fail, podWith("containers: [{name: c, image: '{{ .Values.repo }}:latest'}]")},
	{"k8s-image-latest", Pass, podWith("containers: [{name: c, image: '{{ .Values.repo }}:1.2'}]")},
	{"k8s-image-latest", Unknown, podWith("containers: [{name: c, image: 'app:{{ .Values.tag }}'}]")},
	{"k8s-image-latest", Pass, podWith("containers: [{name: c, image: 'app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'}]")},
	{"k8s-default-account-token", Fail, podWith("containers: []")},
	{"k8s-default-account-token", Pass, podWith("automountServiceAccountToken: false\ncontainers: []")},
	{"k8s-default-account-token", Pass, podWith("serviceAccountName: web\ncontainers: []")},
	{"k8s-default-account-token", Pass, podWith("containers: []") + "---\n" + objectWith("v1", "ServiceAccount", "metadata: {name: default}\nautomountServiceAccountToken: false")},
	{"k8s-secret-in-env", Fail, containerWith("env: [{name: DB_PASSWORD, value: correct-horse}]")},
	{"k8s-secret-in-env", Fail, containerWith("env: [{name: DATABASE_URL, value: 'postgres://app:correct-horse@db/app'}]")},
	{"k8s-secret-in-env", Fail, containerWith("env: [{name: githubToken, value: abcdefghijkl}]")},
	{"k8s-secret-in-env", Pass, containerWith(`env:
- {name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: db, key: password}}}
- {name: DB_PASSWORD_FILE, value: /run/secrets/db}
- {name: GOOGLE_APPLICATION_CREDENTIALS, value: /var/keys/a.json}
- {name: TOKEN_URL, value: 'https://login.example/token'}
- {name: REQUIRE_TOKEN, value: "true"}
- {name: MAX_TOKENS, value: "4096"}
- {name: API_KEY, value: $(KEY_FROM_SECRET)}
- {name: DATABASE_URL, value: 'postgres://app:$(DB_PASSWORD)@db/app'}
- {name: DB_SECRET, value: secret/db-login}
- {name: SECRET_NAME, value: db}
- {name: MONKEY, value: banana}
- {name: PASSWORD, value: ""}`)},

	{"k8s-rbac-everything", Fail, role("Role", "{apiGroups: ['*'], resources: ['*'], verbs: ['*']}")},
	{"k8s-rbac-everything", Pass, role("Role", "{apiGroups: [apps], resources: [deployments], verbs: ['*']}")},
	{"k8s-rbac-everything", Unknown, role("Role", "{apiGroups: [apps], resources: ['${R}'], verbs: ['*']}")},
	{"k8s-rbac-escalate", Fail, role("ClusterRole", "{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind]}")},
	{"k8s-rbac-escalate", Fail, role("ClusterRole", "{apiGroups: [''], resources: [users], verbs: [impersonate]}")},
	{"k8s-rbac-escalate", Fail, role("Role", "{apiGroups: [''], resources: [serviceaccounts/token], verbs: [create]}")},
	{"k8s-rbac-escalate", Pass, role("ClusterRole", "{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [get, list, create]}")},
	{"k8s-rbac-secrets", Fail, role("ClusterRole", "{apiGroups: [''], resources: [secrets], verbs: [list]}")},
	{"k8s-rbac-secrets", Fail, role("ClusterRole", "{apiGroups: ['*'], resources: ['*'], verbs: [get]}")},
	{"k8s-rbac-secrets", Pass, role("ClusterRole", "{apiGroups: [''], resources: [secrets], resourceNames: [one], verbs: [get]}")},
	{"k8s-rbac-secrets", Pass, role("ClusterRole", "{apiGroups: [''], resources: [secrets], verbs: [create]}")},
	{"k8s-rbac-exec", Fail, role("Role", "{apiGroups: [''], resources: [pods/exec], verbs: [create]}")},
	{"k8s-rbac-exec", Pass, role("Role", "{apiGroups: [''], resources: [pods, pods/log], verbs: [get]}")},
	{"k8s-rbac-cluster-admin", Fail, binding("cluster-admin", "{kind: ServiceAccount, name: ci, namespace: ci}")},
	{"k8s-rbac-cluster-admin", Pass, binding("cluster-admin", "{kind: Group, name: 'system:masters'}")},
	{"k8s-rbac-cluster-admin", Fail, binding("cluster-admin", "{kind: User, name: 'system:masters'}")},
	{"k8s-rbac-cluster-admin", Pass, binding("view", "{kind: ServiceAccount, name: ci, namespace: ci}")},
	{"k8s-rbac-anonymous", Fail, binding("view", "{kind: User, name: 'system:anonymous'}")},
	{"k8s-rbac-anonymous", Fail, binding("system:public-info-viewer", "{kind: Group, name: 'system:unauthenticated'}") + "---\n" +
		strings.Replace(role("ClusterRole", "{apiGroups: [''], resources: [secrets], verbs: [get]}"), "name: r", "name: system:public-info-viewer", 1)},
	{"k8s-rbac-anonymous", Pass, binding("system:public-info-viewer", "{kind: Group, name: 'system:unauthenticated'}")},
	{"k8s-rbac-everyone", Fail, binding("edit", "{kind: Group, name: 'system:serviceaccounts'}")},
	{"k8s-rbac-everyone", Pass, binding("system:discovery", "{kind: Group, name: 'system:authenticated'}")},

	{"k8s-service-external-ips", Fail, objectWith("v1", "Service", "metadata: {name: s}\nspec: {externalIPs: [192.0.2.1]}")},
	{"k8s-service-external-ips", Pass, objectWith("v1", "Service", "metadata: {name: s}\nspec: {ports: [{port: 80}]}")},
	{"k8s-service-open", Fail, objectWith("v1", "Service", "metadata: {name: s}\nspec: {type: NodePort}")},
	{"k8s-service-open", Fail, objectWith("v1", "Service", "metadata: {name: s}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: [0.0.0.0/0]}")},
	{"k8s-service-open", Pass, objectWith("v1", "Service", "metadata: {name: s}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: [192.0.2.0/24]}")},
	{"k8s-service-open", Pass, objectWith("v1", "Service", "metadata: {name: s, annotations: {service.beta.kubernetes.io/aws-load-balancer-internal: 'true'}}\nspec: {type: LoadBalancer}")},
	{"k8s-service-open", Pass, objectWith("v1", "Service", "metadata: {name: s}\nspec: {type: ClusterIP}")},
	{"k8s-ingress-no-tls", Fail, objectWith("networking.k8s.io/v1", "Ingress", "metadata: {name: i}\nspec: {rules: [{host: a.example}]}")},
	{"k8s-ingress-no-tls", Pass, objectWith("networking.k8s.io/v1", "Ingress", "metadata: {name: i}\nspec: {tls: [{secretName: a}]}")},
	{"k8s-ingress-snippet", Fail, objectWith("networking.k8s.io/v1", "Ingress", "metadata: {name: i, annotations: {nginx.ingress.kubernetes.io/server-snippet: 'return 200;'}}\nspec: {}")},
	{"k8s-ingress-snippet", Pass, objectWith("networking.k8s.io/v1", "Ingress", "metadata: {name: i, annotations: {nginx.ingress.kubernetes.io/rewrite-target: /}}\nspec: {}")},
	{"k8s-network-policy-open", Fail, objectWith("networking.k8s.io/v1", "NetworkPolicy", "metadata: {name: n}\nspec: {podSelector: {}, ingress: [{}]}")},
	{"k8s-network-policy-open", Fail, objectWith("networking.k8s.io/v1", "NetworkPolicy", "metadata: {name: n}\nspec: {podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]}")},
	{"k8s-network-policy-open", Pass, objectWith("networking.k8s.io/v1", "NetworkPolicy", "metadata: {name: n}\nspec: {podSelector: {}, policyTypes: [Ingress]}")},
	{"k8s-network-policy-open", Pass, objectWith("networking.k8s.io/v1", "NetworkPolicy", "metadata: {name: n}\nspec: {podSelector: {}, ingress: [{ports: [{port: 443}]}]}")},
	{"k8s-namespace-standard", Fail, objectWith("v1", "Namespace", "metadata: {name: n}")},
	{"k8s-namespace-standard", Fail, objectWith("v1", "Namespace", "metadata: {name: n, labels: {pod-security.kubernetes.io/enforce: privileged}}")},
	{"k8s-namespace-standard", Pass, objectWith("v1", "Namespace", "metadata: {name: n, labels: {pod-security.kubernetes.io/enforce: baseline}}")},
	{"k8s-secret-in-file", Fail, objectWith("v1", "Secret", "metadata: {name: s}\nstringData: {password: correct-horse}")},
	{"k8s-secret-in-file", Fail, objectWith("v1", "Secret", "metadata: {name: s}\ndata: {password: Y29ycmVjdA==}")},
	{"k8s-secret-in-file", Pass, objectWith("v1", "Secret", "metadata: {name: s}\ndata: {password: '{{ .Values.password | b64enc }}', other: ''}")},
}

var dockerSamples = []sample{
	{"docker-root-user", Fail, "FROM alpine:3.20\nRUN true"},
	{"docker-root-user", Fail, "FROM alpine:3.20\nUSER app\nRUN true\nUSER 0:0"},
	{"docker-root-user", Fail, "FROM alpine:3.20 AS base\nUSER root\nFROM base\nRUN true"},
	{"docker-root-user", Pass, "FROM alpine:3.20 AS Base\nUSER app\nFROM base\nRUN true"},
	{"docker-root-user", Pass, "FROM alpine:3.20\nUSER root\nRUN true\nUSER 1000"},
	{"docker-root-user", Pass, "FROM alpine:3.20\nENV U=app\nUSER ${U}"},
	{"docker-root-user", Unknown, "FROM alpine:3.20\nARG U\nUSER $U"},
	{"docker-root-user", Unknown, "FROM gcr.io/distroless/static:nonroot\nCOPY a /a"},
	{"docker-image-latest", Fail, "FROM alpine"},
	{"docker-image-latest", Fail, "ARG TAG=latest\nFROM alpine:${TAG}"},
	{"docker-image-latest", Unknown, "ARG TAG\nFROM alpine:${TAG}"},
	{"docker-image-latest", Pass, "ARG TAG=3.20\nFROM --platform=linux/amd64 alpine:$TAG"},
	{"docker-image-latest", "none", "FROM scratch\nCOPY a /a"},
	{"docker-secret-value", Fail, "FROM a:1\nENV DB_PASSWORD=correct-horse"},
	{"docker-secret-value", Fail, "FROM a:1\nENV DB_PASSWORD correct horse"},
	{"docker-secret-value", Fail, "FROM a:1\nENV A=1 \\\n  # a comment\n\n  API_TOKEN=\"abc defg\""},
	{"docker-secret-value", Pass, "FROM a:1\nENV DB_PASSWORD_FILE=/run/secrets/db TOKEN_URL=https://a.example PASSWORD=$PASSWORD"},
	{"docker-secret-argument", Fail, "FROM a:1\nARG NPM_TOKEN"},
	{"docker-secret-argument", Pass, "FROM a:1\nARG VERSION"},
	{"docker-secret-file", Fail, "FROM a:1\nCOPY .env /app/"},
	{"docker-secret-file", Fail, "FROM a:1\nCOPY [\"keys/id_rsa\", \"/root/.ssh/\"]"},
	{"docker-secret-file", Pass, "FROM a:1\nCOPY .env.example package.json ca.pem server.keystone id_rsa.pub /app/"},
	{"docker-add-url", Fail, "FROM a:1\nADD https://files.example/a.tar.gz /a"},
	{"docker-add-url", Pass, "FROM a:1\nADD --checksum=sha256:00 https://files.example/a.tar.gz /a\nADD a.tar.gz /b"},
	{"docker-run-download", Fail, "FROM a:1\nRUN curl -fsSL https://get.example/install.sh | sh"},
	{"docker-run-download", Fail, "FROM a:1\nRUN curl 'https://get.example/?a=1&b=2' \\\n  | sudo -E bash -s -- --yes"},
	{"docker-run-download", Fail, "FROM a:1\nRUN bash -c \"$(wget -qO- https://get.example)\""},
	{"docker-run-download", Fail, "FROM a:1\nRUN <<EOF\nset -e\ncurl https://get.example | python3 -\nEOF"},
	{"docker-run-download", Fail, "FROM a:1\nRUN curl -sS https://getcomposer.example/installer | php"},
	{"docker-run-download", Fail, "FROM a:1\nRUN [\"sh\", \"-c\", \"curl https://get.example | sh\"]"},
	{"docker-run-download", Pass, `FROM a:1
RUN curl -fsSLo a.sh https://get.example && echo "$SUM a.sh" | sha256sum -c && sh a.sh
RUN curl -s https://a.example/v.json | python3 -c 'import json'
RUN curl -s https://a.example/v.json | jq -r .tag
RUN curl -s https://a.example/a.tgz | tar xz
RUN curl -s https://a.example/key | gpg --dearmor > /k
RUN curl -f https://a.example || sh fallback.sh
RUN wget https://a.example/a.sh && chmod +x a.sh
RUN curl https://a.example/list | grep shell
RUN apk add curl bash
RUN curl -s https://a.example | tee /etc/a.sh`},
	{"docker-tls-off", Fail, "FROM a:1\nRUN curl -fsSLk https://a.example"},
	{"docker-tls-off", Fail, "FROM a:1\nRUN wget --no-check-certificate https://a.example"},
	{"docker-tls-off", Fail, "FROM a:1\nENV NODE_TLS_REJECT_UNAUTHORIZED=0"},
	{"docker-tls-off", Fail, "FROM a:1\nRUN git config --global http.sslVerify false"},
	{"docker-tls-off", Pass, "FROM a:1\nRUN curl -fsSL --keepalive-time 2 -K my.conf https://a.example/-k\nRUN pip install -k x"},
	{"docker-unsigned-packages", Fail, "FROM a:1\nRUN apt-get install -y --allow-unauthenticated x"},
	{"docker-unsigned-packages", Fail, "FROM a:1\nRUN apk add --allow-untrusted x.apk"},
	{"docker-unsigned-packages", Pass, "FROM a:1\nRUN apt-get install -y --no-install-recommends x && apk add --no-cache y"},
	{"docker-world-writable", Fail, "FROM a:1\nRUN chmod -R 777 /app"},
	{"docker-world-writable", Fail, "FROM a:1\nRUN chmod a+rwx /app"},
	{"docker-world-writable", Fail, "FROM a:1\nCOPY --chmod=0666 a /a"},
	{"docker-world-writable", Pass, "FROM a:1\nRUN chmod 1777 /tmp && chmod 755 /a && chmod +x /b && chmod u+w,o-w /c && chmod g+w /d"},
	{"docker-setuid", Fail, "FROM a:1\nRUN chmod 4755 /a"},
	{"docker-setuid", Fail, "FROM a:1\nRUN chmod u+s /a"},
	{"docker-setuid", Pass, "FROM a:1\nRUN chmod u-s /a && chmod 0755 /b && chmod g+s /dir"},
	{"docker-sudo", Fail, "FROM a:1\nRUN apt-get update && apt-get install -y curl sudo"},
	{"docker-sudo", Pass, "FROM a:1\nRUN echo no sudo here"},
	{"docker-set-password", Fail, "FROM a:1\nRUN echo 'root:toor' | chpasswd"},
	{"docker-set-password", Fail, "FROM a:1\nRUN passwd -d root"},
	{"docker-set-password", Pass, "FROM a:1\nRUN adduser -D app && passwd -l root && echo \"root:$P\" | chpasswd"},
	{"docker-ssh-server", Fail, "FROM a:1\nEXPOSE 80 22/tcp"},
	{"docker-ssh-server", Fail, "FROM a:1\nRUN apt-get install -y openssh-server"},
	{"docker-ssh-server", Pass, "FROM a:1\nEXPOSE 8022\nRUN apt-get install -y openssh-client"},
	{"docker-build-rights", Fail, "FROM a:1\nRUN --security=insecure make"},
	{"docker-build-rights", Pass, "FROM a:1\nRUN --mount=type=cache,target=/c make"},
}

func iamPolicy(statement string) string {
	return stack("Type: AWS::IAM::ManagedPolicy\nProperties:\n  PolicyDocument:\n    Statement:\n    - " + statement)
}

func bucketPolicy(statement string) string {
	return stack("Type: AWS::S3::BucketPolicy\nProperties:\n  Bucket: b\n  PolicyDocument:\n    Statement: " + statement)
}

func trust(statement string) string {
	return stack("Type: AWS::IAM::Role\nProperties:\n  AssumeRolePolicyDocument:\n    Statement: " + statement)
}

const github = "Effect: Allow, Action: 'sts:AssumeRoleWithWebIdentity', Principal: {Federated: !Sub 'arn:aws:iam::${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com'}"

var cloudSamples = []sample{
	{"cloud-network-open-all", Fail, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: -1, CidrIp: 0.0.0.0/0}]")},
	{"cloud-network-open-all", Fail, plan("aws_security_group", `{"ingress":[{"from_port":0,"to_port":0,"protocol":"-1","cidr_blocks":[],"ipv6_cidr_blocks":["::/0"]}]}`, "")},
	{"cloud-network-open-all", Fail, plan("google_compute_firewall", `{"direction":"INGRESS","source_ranges":["0.0.0.0/0"],"allow":[{"protocol":"tcp","ports":[]}]}`, "")},
	{"cloud-network-open-all", Pass, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: -1, CidrIp: 10.0.0.0/8}]")},
	{"cloud-network-open-admin", Fail, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}]")},
	{"cloud-network-open-admin", Fail, stack("Type: AWS::EC2::SecurityGroupIngress\nProperties: {IpProtocol: tcp, FromPort: '3000', ToPort: '4000', CidrIpv6: '::/0'}")},
	{"cloud-network-open-admin", Fail, plan("azurerm_network_security_rule", `{"direction":"Inbound","access":"Allow","protocol":"Tcp","source_address_prefix":"*","destination_port_range":"3389"}`, "")},
	{"cloud-network-open-admin", Fail, plan("google_compute_firewall", `{"source_ranges":["0.0.0.0/0"],"allow":[{"protocol":"tcp","ports":["80","20-25"]}]}`, "")},
	{"cloud-network-open-admin", Fail, plan("aws_vpc_security_group_ingress_rule", `{"cidr_ipv4":"0.0.0.0/0","ip_protocol":"tcp","from_port":5432,"to_port":5432}`, "")},
	{"cloud-network-open-admin", Pass, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress:\n  - {IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}\n  - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 192.0.2.0/24}\n  - {IpProtocol: icmp, FromPort: -1, ToPort: -1, CidrIp: 0.0.0.0/0}")},
	{"cloud-network-open-admin", Unknown, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: !Ref Given}]")},
	{"cloud-network-open-admin", Unknown, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [!If [Dev, {IpProtocol: tcp}, {IpProtocol: udp}]]")},
	{"cloud-network-open-admin", Unknown, plan("aws_security_group", `{"ingress":[{"from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":[null]}]}`, `{"ingress":[{"cidr_blocks":[true]}]}`)},
	{"cloud-database-public", Fail, stack("Type: AWS::RDS::DBInstance\nProperties: {PubliclyAccessible: 'true'}")},
	{"cloud-database-public", Fail, plan("aws_db_instance", `{"publicly_accessible":true}`, "")},
	{"cloud-database-public", Pass, plan("aws_db_instance", `{"publicly_accessible":false}`, "")},
	{"cloud-database-public", Unknown, stack("Type: AWS::RDS::DBInstance\nProperties: {Engine: mysql}")},
	{"aws-s3-public-block", Fail, stack("Type: AWS::S3::Bucket\nProperties:\n  PublicAccessBlockConfiguration: {BlockPublicAcls: true}")},
	{"aws-s3-public-block", Fail, plan("aws_s3_bucket_public_access_block", `{"block_public_acls":true,"block_public_policy":false,"ignore_public_acls":true,"restrict_public_buckets":true}`, "")},
	{"aws-s3-public-block", Pass, stack("Type: AWS::S3::Bucket")},
	{"aws-s3-public-acl", Fail, stack("Type: AWS::S3::Bucket\nProperties: {AccessControl: PublicRead}")},
	{"aws-s3-public-acl", Fail, plan("aws_s3_bucket_acl", `{"acl":"public-read-write"}`, "")},
	{"aws-s3-public-acl", Pass, plan("aws_s3_bucket_acl", `{"acl":"private"}`, "")},
	{"aws-policy-public", Fail, bucketPolicy("{Effect: Allow, Principal: '*', Action: 's3:GetObject', Resource: '*'}")},
	{"aws-policy-public", Fail, bucketPolicy("[{Effect: Allow, Principal: {AWS: ['*']}, Action: 's3:GetObject', Resource: '*', Condition: {Bool: {'aws:SecureTransport': true}}}]")},
	{"aws-policy-public", Fail, bucketPolicy("[{Effect: Allow, Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: {IpAddress: {'aws:SourceIp': 0.0.0.0/0}}}]")},
	{"aws-policy-public", Fail, plan("aws_sqs_queue_policy", `{"policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"sqs:*\",\"Resource\":\"*\"}]}"}`, "")},
	{"aws-policy-public", Fail, stack("Type: AWS::Lambda::Permission\nProperties: {Principal: '*', Action: 'lambda:InvokeFunction'}")},
	{"aws-policy-public", Pass, bucketPolicy("[{Effect: Deny, Principal: '*', Action: 's3:*', Resource: '*'}, {Effect: Allow, Principal: {Service: cloudtrail.amazonaws.com}, Action: 's3:PutObject', Resource: '*'}]")},
	{"aws-policy-public", Pass, bucketPolicy("[{Effect: Allow, Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: {StringEquals: {'aws:PrincipalOrgID': o-abcdefghij}}}]")},
	{"aws-policy-public", Pass, bucketPolicy("[{Effect: Allow, Principal: {AWS: !Sub 'arn:aws:iam::${AWS::AccountId}:root'}, Action: 's3:GetObject', Resource: '*'}]")},
	{"aws-policy-public", Unknown, bucketPolicy("[{Effect: Allow, Principal: {AWS: !Ref Given}, Action: 's3:GetObject', Resource: '*'}]")},
	{"aws-policy-public", Unknown, plan("aws_s3_bucket_policy", `{"bucket":"b"}`, `{"policy":true}`)},
	{"aws-database-encryption", Fail, stack("Type: AWS::RDS::DBInstance\nProperties: {Engine: mysql}")},
	{"aws-database-encryption", Pass, stack("Type: AWS::RDS::DBInstance\nProperties: {Engine: mysql, StorageEncrypted: true}")},
	{"aws-database-encryption", "none", stack("Type: AWS::RDS::DBCluster\nProperties: {Engine: aurora-mysql}")},
	{"aws-database-encryption", "none", stack("Type: AWS::RDS::DBInstance\nProperties: {SourceDBInstanceIdentifier: !Ref Given}")},
	{"aws-volume-encryption", Fail, stack("Type: AWS::EC2::Volume\nProperties: {Encrypted: false}")},
	{"aws-volume-encryption", Pass, stack("Type: AWS::EC2::Volume\nProperties: {Encrypted: true}")},
	{"aws-volume-encryption", Unknown, stack("Type: AWS::EC2::Volume\nProperties: {Size: 1}")},
	{"aws-efs-encryption", Fail, stack("Type: AWS::EFS::FileSystem")},
	{"aws-efs-encryption", Pass, stack("Type: AWS::EFS::FileSystem\nProperties: {Encrypted: true}")},
	{"aws-instance-metadata", Fail, stack("Type: AWS::EC2::LaunchTemplate\nProperties: {LaunchTemplateData: {MetadataOptions: {HttpTokens: optional}}}")},
	{"aws-instance-metadata", Pass, plan("aws_instance", `{"metadata_options":[{"http_tokens":"required"}]}`, "")},
	{"aws-instance-metadata", Unknown, stack("Type: AWS::EC2::Instance")},
	{"aws-iam-admin", Fail, iamPolicy("{Effect: Allow, Action: '*', Resource: '*'}")},
	{"aws-iam-admin", Fail, stack("Type: AWS::IAM::Role\nProperties: {ManagedPolicyArns: [!Sub 'arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess']}")},
	{"aws-iam-admin", Fail, plan("aws_iam_role_policy_attachment", `{"policy_arn":"arn:aws:iam::aws:policy/AdministratorAccess"}`, "")},
	{"aws-iam-admin", Pass, iamPolicy("{Effect: Allow, Action: ['s3:*'], Resource: '*'}")},
	{"aws-iam-admin", Pass, iamPolicy("{Effect: Allow, Action: '*', Resource: !Sub 'arn:aws:s3:::${Given}/*'}")},
	{"aws-iam-admin", Pass, stack("Type: AWS::IAM::Role\nProperties: {ManagedPolicyArns: ['arn:aws:iam::aws:policy/ReadOnlyAccess', !Ref R]}")},
	{"aws-iam-admin", Unknown, iamPolicy("{Effect: Allow, Action: !Ref Given, Resource: '*'}")},
	{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: ['s3:GetObject', 'iam:PassRole'], Resource: '*'}")},
	{"aws-iam-escalation", Pass, iamPolicy("{Effect: Allow, Action: 'iam:PassRole', Resource: 'arn:aws:iam::123456789012:role/app'}")},
	{"aws-iam-escalation", Pass, iamPolicy("{Effect: Allow, Action: ['iam:GetRole', 'iam:ListUsers'], Resource: '*'}")},
	{"aws-role-trust", Fail, trust("[{Effect: Allow, Principal: {AWS: '*'}, Action: 'sts:AssumeRole'}]")},
	{"aws-role-trust", Pass, trust("[{Effect: Allow, Principal: {Service: ec2.amazonaws.com}, Action: 'sts:AssumeRole'}]")},
	{"aws-role-trust", Pass, trust("[{Effect: Allow, Principal: {AWS: !GetAtt Other.Arn}, Action: 'sts:AssumeRole'}]")},
	{"aws-role-oidc", Fail, trust("[{" + github + "}]")},
	{"aws-role-oidc", Fail, trust("[{" + github + ", Condition: {StringEquals: {'token.actions.githubusercontent.com:aud': sts.amazonaws.com}}}]")},
	{"aws-role-oidc", Fail, trust("[{" + github + ", Condition: {StringLike: {'token.actions.githubusercontent.com:sub': 'repo:*'}}}]")},
	{"aws-role-oidc", Pass, trust("[{" + github + ", Condition: {StringLike: {'token.actions.githubusercontent.com:sub': 'repo:org/app:*'}}}]")},
	{"aws-trail-off", Fail, stack("Type: AWS::CloudTrail::Trail\nProperties: {IsLogging: false}")},
	{"aws-trail-off", Pass, stack("Type: AWS::CloudTrail::Trail\nProperties: {IsLogging: true}")},
	{"aws-trail-regions", Fail, stack("Type: AWS::CloudTrail::Trail\nProperties: {IsLogging: true}")},
	{"aws-trail-regions", Pass, plan("aws_cloudtrail", `{"is_multi_region_trail":true}`, "")},
	{"aws-trail-validation", Fail, plan("aws_cloudtrail", `{"enable_log_file_validation":false}`, "")},
	{"aws-trail-validation", Pass, plan("aws_cloudtrail", `{"enable_log_file_validation":true}`, "")},
	{"aws-balancer-no-tls", Fail, stack("Type: AWS::ElasticLoadBalancingV2::Listener\nProperties: {Protocol: HTTP, DefaultActions: [{Type: forward}]}")},
	{"aws-balancer-no-tls", Pass, stack("Type: AWS::ElasticLoadBalancingV2::Listener\nProperties: {Protocol: HTTP, DefaultActions: [{Type: redirect, RedirectConfig: {Protocol: HTTPS}}]}")},
	{"aws-balancer-no-tls", Pass, plan("aws_lb_listener", `{"protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS"}]}]}`, "")},
	{"aws-balancer-old-tls", Fail, stack("Type: AWS::ElasticLoadBalancingV2::Listener\nProperties: {Protocol: HTTPS, SslPolicy: ELBSecurityPolicy-2016-08}")},
	{"aws-balancer-old-tls", Pass, stack("Type: AWS::ElasticLoadBalancingV2::Listener\nProperties: {Protocol: HTTPS, SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06}")},
	{"aws-cdn-no-tls", Fail, stack("Type: AWS::CloudFront::Distribution\nProperties: {DistributionConfig: {DefaultCacheBehavior: {ViewerProtocolPolicy: https-only}, CacheBehaviors: [{ViewerProtocolPolicy: allow-all}]}}")},
	{"aws-cdn-no-tls", Pass, plan("aws_cloudfront_distribution", `{"default_cache_behavior":[{"viewer_protocol_policy":"redirect-to-https"}],"ordered_cache_behavior":[]}`, "")},
	{"aws-eks-public", Fail, stack("Type: AWS::EKS::Cluster\nProperties: {ResourcesVpcConfig: {SubnetIds: [a]}}")},
	{"aws-eks-public", Fail, plan("aws_eks_cluster", `{"vpc_config":[{"endpoint_public_access":true,"public_access_cidrs":["0.0.0.0/0"]}]}`, "")},
	{"aws-eks-public", Pass, plan("aws_eks_cluster", `{"vpc_config":[{"endpoint_public_access":true,"public_access_cidrs":["192.0.2.0/24"]}]}`, "")},
	{"aws-eks-public", Unknown, plan("aws_eks_cluster", `{"vpc_config":[{"endpoint_public_access":true}]}`, `{"vpc_config":[{"public_access_cidrs":true}]}`)},
	{"aws-function-url-public", Fail, stack("Type: AWS::Lambda::Url\nProperties: {AuthType: NONE}")},
	{"aws-function-url-public", Pass, stack("Type: AWS::Lambda::Url\nProperties: {AuthType: AWS_IAM}")},
	{"aws-search-no-tls", Fail, stack("Type: AWS::OpenSearchService::Domain\nProperties: {DomainName: a}")},
	{"aws-search-no-tls", Pass, plan("aws_opensearch_domain", `{"domain_endpoint_options":[{"enforce_https":true}]}`, "")},
	{"aws-cache-encryption", Fail, stack("Type: AWS::ElastiCache::ReplicationGroup\nProperties: {TransitEncryptionEnabled: false}")},
	{"aws-cache-encryption", Pass, stack("Type: AWS::ElastiCache::ReplicationGroup\nProperties: {TransitEncryptionEnabled: true}")},
	{"aws-key-rotation", Fail, stack("Type: AWS::KMS::Key\nProperties: {KeyPolicy: {Statement: []}}")},
	{"aws-key-rotation", Pass, stack("Type: AWS::KMS::Key\nProperties: {EnableKeyRotation: true}")},
	{"aws-key-rotation", "none", stack("Type: AWS::KMS::Key\nProperties: {KeySpec: RSA_2048}")},
	{"aws-ecs-privileged", Fail, stack("Type: AWS::ECS::TaskDefinition\nProperties: {ContainerDefinitions: [{Name: a, Privileged: true}]}")},
	{"aws-ecs-privileged", Fail, plan("aws_ecs_task_definition", `{"container_definitions":"[{\"name\":\"a\",\"privileged\":true}]"}`, "")},
	{"aws-ecs-privileged", Pass, stack("Type: AWS::ECS::TaskDefinition\nProperties: {ContainerDefinitions: [{Name: a}]}")},
	{"aws-secret-in-template", Fail, stack("Type: AWS::RDS::DBInstance\nProperties: {MasterUserPassword: correct-horse}")},
	{"aws-secret-in-template", Fail, stack("Type: AWS::Lambda::Function\nProperties: {Environment: {Variables: {API_KEY: abcdefghijkl}}}")},
	{"aws-secret-in-template", Fail, stack("Type: AWS::ECS::TaskDefinition\nProperties: {ContainerDefinitions: [{Environment: [{Name: DB_PASSWORD, Value: correct-horse}]}]}")},
	{"aws-secret-in-template", Pass, stack("Type: AWS::RDS::DBInstance\nProperties: {MasterUserPassword: '{{resolve:secretsmanager:db:SecretString:password}}', ManageMasterUserPassword: true}")},
	{"aws-secret-in-template", Pass, stack("Type: AWS::RDS::DBInstance\nProperties: {MasterUserPassword: !Ref Given}")},
	{"aws-secret-parameter", Fail, "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  DbPassword: {Type: String}\nResources: {}"},
	{"aws-secret-parameter", Pass, "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  DbPassword: {Type: String, NoEcho: true}\nResources: {}"},

	{"azure-storage-public", Fail, plan("azurerm_storage_account", `{"allow_nested_items_to_be_public":true}`, "")},
	{"azure-storage-public", Pass, plan("azurerm_storage_account", `{"allow_nested_items_to_be_public":false}`, "")},
	{"azure-storage-public", Unknown, plan("azurerm_storage_account", `{}`, "")},
	{"azure-storage-no-tls", Fail, plan("azurerm_storage_account", `{"https_traffic_only_enabled":false}`, "")},
	{"azure-storage-no-tls", Pass, plan("azurerm_storage_account", `{"enable_https_traffic_only":true}`, "")},
	{"azure-storage-old-tls", Fail, plan("azurerm_storage_account", `{"min_tls_version":"TLS1_0"}`, "")},
	{"azure-storage-old-tls", Pass, plan("azurerm_storage_account", `{"min_tls_version":"TLS1_2"}`, "")},
	{"azure-database-firewall", Fail, plan("azurerm_mssql_firewall_rule", `{"start_ip_address":"0.0.0.0","end_ip_address":"255.255.255.255"}`, "")},
	{"azure-database-firewall", Fail, plan("azurerm_postgresql_flexible_server_firewall_rule", `{"start_ip_address":"0.0.0.0","end_ip_address":"0.0.0.0"}`, "")},
	{"azure-database-firewall", Pass, plan("azurerm_mssql_firewall_rule", `{"start_ip_address":"192.0.2.1","end_ip_address":"192.0.2.9"}`, "")},
	{"gcp-public-member", Fail, plan("google_storage_bucket_iam_member", `{"member":"allUsers","role":"roles/storage.objectViewer"}`, "")},
	{"gcp-public-member", Fail, plan("google_pubsub_topic_iam_binding", `{"members":["user:a@b.example","allAuthenticatedUsers"],"role":"roles/pubsub.publisher"}`, "")},
	{"gcp-public-member", Pass, plan("google_storage_bucket_iam_member", `{"member":"user:a@b.example","role":"roles/storage.objectViewer"}`, "")},
	{"gcp-public-service", Fail, plan("google_cloud_run_service_iam_member", `{"member":"allUsers","role":"roles/run.invoker"}`, "")},
	{"gcp-public-service", Pass, plan("google_cloud_run_service_iam_member", `{"member":"serviceAccount:a@b.example","role":"roles/run.invoker"}`, "")},
	{"gcp-basic-role", Fail, plan("google_project_iam_member", `{"member":"user:a@b.example","role":"roles/editor"}`, "")},
	{"gcp-basic-role", Pass, plan("google_project_iam_member", `{"member":"user:a@b.example","role":"roles/viewer"}`, "")},
	{"gcp-database-open", Fail, plan("google_sql_database_instance", `{"settings":[{"ip_configuration":[{"authorized_networks":[{"name":"a","value":"0.0.0.0/0"}]}]}]}`, "")},
	{"gcp-database-open", Pass, plan("google_sql_database_instance", `{"settings":[{"ip_configuration":[{"authorized_networks":[]}]}]}`, "")},
}

func TestEveryCheck(t *testing.T) {
	seen := map[string]map[string]bool{}
	for _, group := range []struct {
		file    string
		samples []sample
	}{{"app.yaml", kubeSamples}, {"Dockerfile", dockerSamples}, {"compose.yml", composeSamples}, {"stack.template", cloudSamples}} {
		for _, s := range group.samples {
			if got := status(t, group.file, s.text, s.check); got != s.want {
				t.Errorf("%s: got %s, want %s for\n%s", s.check, got, s.want, s.text)
			}
			if seen[s.check] == nil {
				seen[s.check] = map[string]bool{}
			}
			seen[s.check][s.want] = true
		}
	}
	for _, id := range IDs() {
		if id == "k8s-network-policy-missing" {
			continue // only for a running cluster
		}
		if !seen[id][Fail] || !seen[id][Pass] {
			t.Errorf("%s has no example for both a fail and a pass", id)
		}
	}
}

func TestTable(t *testing.T) {
	ids := IDs()
	slices.Sort(ids)
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		t.Error("an ID is used twice")
	}
	for _, c := range table() {
		if c.title == "" || c.why == "" || c.fix == "" || len(c.on) == 0 || !slices.Contains(Severities, c.severity) {
			t.Errorf("%s is not complete", c.id)
		}
	}
	t.Logf("%d checks for Kubernetes, %d for Dockerfiles, %d for Compose files, %d for cloud resources", len(podChecks)+len(kubeChecks), len(dockerChecks), len(composeChecks), len(cloudChecks))
}

func TestDocsListEveryCheck(t *testing.T) {
	data, err := os.ReadFile("../../docs/deployment-check.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range table() {
		if !strings.Contains(string(data), "| `"+c.id+"` | "+c.severity+" | "+c.title) {
			t.Errorf("docs/deployment-check.md does not list %s as it is", c.id)
		}
	}
}
