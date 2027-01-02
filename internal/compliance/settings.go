package compliance

import (
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/filecheck"
)

// A topic joins the checks of AWS, clusters, deployment files and GitHub that are
// about one thing. A requirement names topics, and only those that its text is about.
const (
	topicAccess     = "access"     // who may read, change or run something
	topicSignIn     = "sign-in"    // how people prove who they are
	topicNetwork    = "network"    // what can be reached from where
	topicTransport  = "transport"  // encryption on the way
	topicEncryption = "encryption" // encryption of what is stored
	topicLogging    = "logging"    // records of what happened
	topicSecrets    = "secrets"    // passwords and keys
	topicHardening  = "hardening"  // safe settings
)

// topics holds every check of the three lists once. A unit test demands that.
var topics = map[string][]string{
	topicAccess: {
		"account_public_access_block_incomplete", "public_access_block_incomplete", "bucket_policy_public", "bucket_acl_public",
		"public_db_snapshot", "public_db_cluster_snapshot", "public_disk_snapshot", "public_image", "public_function_url", "public_function_policy",
		"admin_policy_custom", "admin_compute_role", "rights_lead_to_admin", "unused_rights",
		"role_trusts_anyone", "role_trusts_outside_account", "role_trusts_any_github_repo",
		"aws-function-url-public", "aws-iam-admin", "aws-iam-escalation", "aws-policy-public", "aws-role-oidc", "aws-role-trust", "aws-s3-public-acl", "aws-s3-public-block",
		"azure-storage-public", "gcp-public-member", "gcp-public-service", "gcp-basic-role",
		"k8s-rbac-everything", "k8s-rbac-escalate", "k8s-rbac-secrets", "k8s-rbac-exec", "k8s-rbac-cluster-admin", "k8s-rbac-anonymous", "k8s-rbac-everyone", "k8s-default-account-token",
		"github-workflow-write", "github-workflow-approve", "github-deploy-key-write", "github-outside-admin",
	},
	topicSignIn: {"root_without_mfa", "user_without_mfa", "unused_console_password", "weak_password_policy", "compose-no-password", "github-org-second-factor"},
	topicNetwork: {
		"open_ingress", "all_ports_open", "public_database", "eks_public_endpoint", "aws-eks-public",
		"cloud-network-open-all", "cloud-network-open-admin", "cloud-database-public", "azure-database-firewall", "gcp-database-open",
		"k8s-host-network", "k8s-host-port", "k8s-service-external-ips", "k8s-service-open", "k8s-network-policy-open", "k8s-network-policy-missing", "compose-open-database",
	},
	topicTransport: {
		"aws-balancer-no-tls", "aws-balancer-old-tls", "aws-cdn-no-tls", "aws-search-no-tls", "k8s-ingress-no-tls", "docker-tls-off", "github-webhook-tls",
		"azure-storage-no-tls", "azure-storage-old-tls",
	},
	topicEncryption: {
		"database_unencrypted", "disk_encryption_default_off", "aws-cache-encryption", "aws-database-encryption", "aws-efs-encryption", "aws-volume-encryption", "aws-key-rotation",
	},
	topicLogging: {
		"no_trail", "trail_not_logging", "trail_delivery_failing", "trail_misses_management_events", "trail_without_validation",
		"aws-trail-off", "aws-trail-regions", "aws-trail-validation",
	},
	topicSecrets: {
		"root_access_key", "unused_access_key", "old_access_key", "admin_access_key", "aws-secret-in-template", "aws-secret-parameter",
		"k8s-secret-in-env", "k8s-secret-in-file", "compose-secret-value", "docker-secret-argument", "docker-secret-file", "docker-secret-value", "docker-set-password",
		"github-deploy-key-old", "github-webhook-secret", "github-secret-scanning", "github-push-protection",
	},
	topicHardening: {
		"guardduty_off", "imdsv1_allowed", "aws-instance-metadata", "aws-ecs-privileged",
		"k8s-privileged", "k8s-host-pid", "k8s-host-ipc", "k8s-host-cgroup", "k8s-host-process", "k8s-capabilities-added", "k8s-host-path-sensitive", "k8s-host-path",
		"k8s-probe-host", "k8s-apparmor-off", "k8s-selinux", "k8s-proc-mount", "k8s-seccomp-off", "k8s-sysctls", "k8s-seccomp-default", "k8s-privilege-escalation",
		"k8s-run-as-non-root", "k8s-run-as-root", "k8s-capabilities-kept", "k8s-proc-mount-own-users", "k8s-volume-types", "k8s-read-only-root", "k8s-memory-limit",
		"k8s-image-latest", "k8s-ingress-snippet", "k8s-namespace-standard",
		"compose-capabilities-added", "compose-docker-socket", "compose-host-namespace", "compose-host-path", "compose-image-latest", "compose-privileged", "compose-protection-off", "compose-root-user",
		"docker-add-url", "docker-build-rights", "docker-image-latest", "docker-root-user", "docker-run-download", "docker-setuid", "docker-ssh-server", "docker-sudo", "docker-unsigned-packages", "docker-world-writable",
		"github-branch-unprotected", "github-no-review", "github-force-push",
	},
}

// The results of one check. Accepted means that it only failed where somebody
// accepted it or turned it off.
const (
	SettingPass     = "pass"
	SettingFail     = "fail"
	SettingUnknown  = "unknown"
	SettingAccepted = "accepted"
)

// Settings is one result about an AWS account, a cluster, files or a repository.
type Settings struct {
	Source string
	At     time.Time         // zero when it is not known
	Checks map[string]string // the result of each check
	Stale  string            // why a pass does not count any more
}

// SettingsLine is what one result says about a requirement.
type SettingsLine struct {
	Source   string     `json:"source"`
	At       *time.Time `json:"checked_at,omitempty"`
	Pass     int        `json:"pass"`
	Fail     int        `json:"fail"`
	Unknown  int        `json:"unknown"`
	Accepted int        `json:"accepted"`
	Failed   []string   `json:"failed_checks"`
	Stale    string     `json:"stale,omitempty"`
}

// settingsLine gives ok=false when the result has no check for these topics.
func settingsLine(s Settings, names []string) (line SettingsLine, ok bool) {
	line = SettingsLine{Source: s.Source, Failed: []string{}, Stale: s.Stale}
	if !s.At.IsZero() {
		line.At = &s.At
	}
	for _, topic := range names {
		for _, check := range topics[topic] {
			switch result := s.Checks[check]; {
			case result == "":
				continue
			case result == SettingFail:
				line.Fail++
				line.Failed = append(line.Failed, check)
			case result == SettingAccepted:
				line.Accepted++
			case result == SettingPass && s.Stale == "":
				line.Pass++
			default:
				line.Unknown++
			}
			ok = true
		}
	}
	return line, ok
}

// FromReport reads what `1sec check --files`, `--cluster` or `--github` saved as JSON.
func FromReport(r *filecheck.Report, name string) Settings {
	s := Settings{Source: "files (" + name + ")", At: r.Made, Checks: map[string]string{}}
	switch {
	case r.Cluster:
		s.Source = "cluster (" + name + ")"
	case r.GitHub != "":
		s.Source = "GitHub " + r.GitHub
	}
	if r.Incomplete() {
		s.Stale = "a part was not read"
	}
	worse := []string{SettingPass, SettingAccepted, SettingUnknown, SettingFail}
	set := func(check, result string) {
		if slices.Index(worse, result) > slices.Index(worse, s.Checks[check]) {
			s.Checks[check] = result
		}
	}
	for id, counts := range r.Checks {
		if counts.Pass+counts.Fail > 0 {
			set(id, SettingPass) // the findings below say what failed; parts of a cluster itself do not count
		}
		if counts.Unknown > 0 {
			set(id, SettingUnknown)
		}
		if counts.Skipped > 0 {
			set(id, SettingAccepted)
		}
	}
	for _, f := range r.Findings {
		if f.Status == filecheck.Fail && !f.System {
			set(f.Check, SettingFail)
		}
	}
	return s
}

// tooOld marks results from before the period. Settings can have changed since then.
func (s Settings) tooOld(since time.Time) Settings {
	switch {
	case s.Stale != "":
	case s.At.IsZero():
		s.Stale = "nobody knows how old this result is"
	case s.At.Before(since):
		s.Stale = "the result is older than the period"
	}
	return s
}
