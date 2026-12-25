package cloudposture

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type line struct {
	kind, ip, agent string
	details         map[string]any
	times           int
	every           time.Duration
}

// reports plays log lines and counts what was reported. {i} becomes the number
// of the repetition.
func reports(t *testing.T, lines ...line) map[string]int {
	t.Helper()
	got := map[string]int{}
	synctest.Test(t, func(t *testing.T) {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
		pipeline.AddHandler(func(a *core.Alert) { got[a.Severity.String()+" "+a.Type]++ })
		m := New()
		if err := m.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		defer m.Stop()
		for _, l := range lines {
			for i := range max(l.times, 1) {
				e := core.NewSecurityEvent("test", l.kind, core.SeverityInfo, "x")
				e.SourceIP, e.UserAgent = l.ip, l.agent
				for k, v := range l.details {
					if s, ok := v.(string); ok {
						v = replaceNumber(s, i)
					}
					e.Details[k] = v
				}
				if err := m.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
				time.Sleep(max(l.every, time.Millisecond))
			}
		}
	})
	return got
}

func replaceNumber(s string, i int) string {
	for j := range len(s) - 2 {
		if s[j:j+3] == "{i}" {
			return s[:j] + fmt.Sprint(i) + s[j+3:]
		}
	}
	return s
}

func TestCloudAccountStory(t *testing.T) {
	type d = map[string]any
	const out, away = "198.51.100.7", "203.0.113.9"
	server := "arn:aws:sts::111122223333:assumed-role/web/i-0abc12345678"
	locked := d{"x-amz-server-side-encryption-customer-algorithm": "AES256"}
	for _, c := range []struct {
		name  string
		lines []line
		want  map[string]int
	}{
		{"success written as an error code", []line{{kind: "audit_log", details: d{"action": "StopLogging", "error_code": 0.0}}, {kind: "audit_log", details: d{"action": "StopLogging", "error_code": "None"}}},
			map[string]int{"HIGH cloud_logging_stopped": 2}},
		{"refused in two fields", []line{{kind: "audit_log", details: d{"action": "StopLogging", "outcome": "failure", "status": "failed"}}, {kind: "audit_log", details: d{"action": "StopLogging", "status": 403.0}}, {kind: "audit_log", details: d{"action": "StopLogging", "outcome": "AccessDenied"}}},
			map[string]int{}},

		{"server at a new address with its own programs", []line{
			{kind: "audit_log", ip: out, agent: "aws-sdk-go/1.5", details: d{"action": "DescribeTags", "user": server}},
			{kind: "audit_log", ip: out, agent: "Boto3/1.3", details: d{"action": "GetSecretValue", "resource": "db", "user": server}},
			{kind: "audit_log", ip: away, agent: "Boto3/1.3", details: d{"action": "GetSecretValue", "resource": "db", "user": server}, times: 288, every: 5 * time.Minute}},
			map[string]int{}},
		{"server's keys used by somebody without a name", []line{
			{kind: "audit_log", ip: out, agent: "Boto3/1.3", details: d{"action": "GetSecretValue", "resource": "db", "user": server}},
			{kind: "audit_log", ip: away, details: d{"action": "ListBuckets", "user": server}},
			{kind: "audit_log", ip: away, details: d{"action": "GetSecretValue", "resource": "s{i}", "user": server}, times: 15}},
			map[string]int{"MEDIUM cloud_identity_stolen": 1, "HIGH cloud_identity_stolen": 1}},

		{"files locked after one locked file a day earlier", []line{
			{kind: "audit_log", details: d{"action": "CopyObject", "resource": "b/0", "user": "u", "request": locked}, every: 25 * time.Hour},
			{kind: "audit_log", details: d{"action": "CopyObject", "resource": "b/{i}", "user": "u", "request": locked}, times: 200, every: time.Second}},
			map[string]int{"CRITICAL cloud_ransom": 1}},
		{"files locked under many session names", []line{
			{kind: "audit_log", details: d{"action": "CopyObject", "resource": "b/{i}", "user": "assumed-role/x/s{i}", "request": locked}, times: 200, every: time.Second}},
			map[string]int{"CRITICAL cloud_ransom": 1}},
		{"nightly backup with its own key", []line{
			{kind: "audit_log", details: d{"action": "PutObject", "resource": "b/1-{i}", "user": "assumed-role/backup/run-1", "request": locked}, times: 200, every: time.Second},
			{kind: "audit_log", details: d{"action": "PutObject", "resource": "b/2-{i}", "user": "assumed-role/backup/run-2", "request": locked}, times: 2000, every: 10 * time.Minute}},
			map[string]int{"HIGH cloud_ransom": 1}},
		{"the CloudTrail form of the same request, and a date for the demand", []line{
			{kind: "audit_log", ip: away, details: d{"action": "CopyObject", "resource": "arn:aws:s3:::b/{i}", "user": "sync", "additionalEventData": d{"SSEApplied": "SSE_C"}}, times: 60, every: time.Second},
			{kind: "config_change", ip: away, details: d{"action": "PutBucketLifecycle", "resource": "b", "user": "sync", "new_value": `{"Rules":[{"Filter":{"Prefix":""},"Expiration":{"Days":7}}]}`}}},
			map[string]int{"CRITICAL cloud_ransom": 1, "CRITICAL cloud_deletion_planned": 1}},
		{"old logs deleted after a year, scratch after a day", []line{
			{kind: "config_change", details: d{"action": "PutBucketLifecycle", "resource": "b", "user": "u", "new_value": `{"Rules":[{"Filter":{"Prefix":""},"Expiration":{"Days":365}}]}`}},
			{kind: "config_change", details: d{"action": "PutBucketLifecycle", "resource": "ci-tmp", "user": "u", "new_value": `{"Rules":[{"Filter":{"Prefix":""},"Expiration":{"Days":1}}]}`}}},
			map[string]int{"LOW cloud_deletion_planned": 1}},

		{"stolen key asks, looks and takes", []line{
			{kind: "api_key_usage", ip: away, details: d{"action": "GetCallerIdentity", "user": "deploy"}},
			{kind: "audit_log", ip: away, details: d{"action": "ListSecrets", "user": "deploy"}},
			{kind: "audit_log", ip: away, details: d{"action": "GetSecretValue", "resource": "customer-{i}", "user": "deploy"}, times: 60, every: time.Second}},
			map[string]int{"HIGH cloud_secrets_read": 1}},
		{"cluster tool copies its secrets every hour", []line{
			{kind: "audit_log", ip: away, details: d{"action": "ListSecrets", "user": "assumed-role/external-secrets/1"}},
			{kind: "audit_log", ip: away, details: d{"action": "GetSecretValue", "resource": "s{i}", "user": "assumed-role/external-secrets/1"}, times: 3000, every: 2 * time.Minute}},
			map[string]int{"LOW cloud_secrets_read": 1}},
		{"stored files taken", []line{
			{kind: "service_account_activity", ip: away, details: d{"action": "sts:GetCallerIdentity", "principal_id": "AROA5X:i-0c81"}},
			{kind: "service_account_activity", ip: away, details: d{"action": "s3:ListBuckets", "principal_id": "AROA5X:i-0c81"}},
			{kind: "service_account_activity", ip: away, details: d{"action": "s3:GetObject", "resource": "s3://b/{i}", "principal_id": "AROA5X:i-0c81"}, times: 150, every: time.Second}},
			map[string]int{"HIGH cloud_files_taken": 1}},
		{"nightly copy of a storage", []line{
			{kind: "audit_log", ip: away, details: d{"action": "ListObjects", "user": "copy"}},
			{kind: "audit_log", ip: away, details: d{"action": "GetObject", "resource": "s3://b/{i}", "user": "copy"}, times: 500, every: time.Second}},
			map[string]int{}},

		{"graphics machines after asking for limits", []line{
			{kind: "audit_log", ip: away, details: d{"action": "GetServiceQuota", "region": "r{i}", "user": "mailer"}, times: 12},
			{kind: "audit_log", ip: away, details: d{"action": "RunInstances", "resource": "p4d.24xlarge x 8", "region": "sa-east-1", "user": "mailer"}, times: 10}},
			map[string]int{"HIGH cloud_mining": 1}},
		{"model server in two regions", []line{
			{kind: "audit_log", details: d{"action": "RunInstances", "resource": "p4d.24xlarge", "region": "r{i}", "user": "terraform"}, times: 2}},
			map[string]int{"MEDIUM cloud_region_spread": 1}},
		{"machines without a named account are not one person", []line{
			{kind: "audit_log", details: d{"action": "RunInstances", "resource": "p4d.24xlarge", "region": "r{i}"}, times: 9}},
			map[string]int{}},

		{"foreign server may vouch for staff", []line{{kind: "audit_log", details: d{"operation": "Set domain authentication", "resource": "domain/a.example", "old_value": "Managed", "new_value": "Federated, issuer http://x.example/1", "user": "admin"}}},
			map[string]int{"HIGH sign_in_trust_changed": 1}},
		{"app may read all mail", []line{{kind: "audit_log", details: d{"operation": "Add app role assignment to service principal", "resource": "sp/a", "new_value": "full_access_as_app", "user": "admin"}}, {kind: "audit_log", details: d{"operation": "Add app role assignment to service principal", "resource": "sp/a", "new_value": "User.Read", "user": "admin"}}},
			map[string]int{"HIGH app_rights_granted": 1}},
		{"program for all computers", []line{{kind: "config_change", details: d{"resource_type": "groupPolicyContainer", "resource": "Default Domain Policy", "user": "adm", "action": "modify", "new_value": `Scheduled task: \\d.example\SYSVOL\run.exe`}}, {kind: "config_change", details: d{"resource_type": "groupPolicyContainer", "resource": "Screen lock", "user": "adm", "action": "modify", "new_value": "ScreenSaveTimeOut=600"}}},
			map[string]int{"HIGH group_policy_program": 1}},
		{"all code copied, and the nightly mirror", []line{
			{kind: "audit_log", details: d{"action": "git.clone", "resource": "o/{i}", "user": "ext-helper"}, times: 40},
			{kind: "audit_log", details: d{"action": "git.clone", "resource": "o/{i}", "user": "mirror-bot"}, times: 40}},
			map[string]int{"MEDIUM code_repositories_copied": 1, "LOW code_repositories_copied": 1}},

		{"own office becomes a trusted place", []line{{kind: "audit_log", ip: "80.152.10.7", details: d{"action": "update named location", "user": "admin", "new_value": "80.152.10.0/24"}}},
			map[string]int{"MEDIUM sign_in_rule_weakened": 1}},
		{"own address behind another one", []line{{kind: "audit_log", ip: "80.152.10.7", details: d{"action": "update named location", "user": "admin", "new_value": "192.0.2.0/24, 80.152.10.7/32"}}},
			map[string]int{"MEDIUM sign_in_rule_weakened": 1}},
		{"half the internet is trusted", []line{{kind: "audit_log", ip: "10.0.0.7", details: d{"action": "update named location", "user": "admin", "new_value": "0.0.0.0/1"}}},
			map[string]int{"HIGH sign_in_rule_weakened": 1}},

		{"sample key from the manual", []line{{kind: "secret_detected", details: d{"content": "key = AKIAIOSFODNN7EXAMPLE"}}, {kind: "audit_log", details: d{"action": "x", "content": "key = AKIAIOSFODNN7EXAMPLE"}}},
			map[string]int{}},
		{"website files", []line{{kind: "config_change", details: d{"resource": "b", "resource_type": "s3_bucket", "operation": "PutBucketPolicy", "public_access": true, "annotations": d{"data-class": "public"}}}},
			map[string]int{"LOW public_bucket": 1}},
		{"copy for the own second account", []line{{kind: "audit_log", details: d{"operation": "ModifyDBSnapshotAttribute", "new_value": "restore: add account 551200348999 (organization member: dr-standby)", "user": "dr"}}},
			map[string]int{"LOW cloud_disk_shared": 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := reports(t, c.lines...); fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
