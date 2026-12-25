package cloudposture

import (
	"fmt"
	"testing"
)

func TestSharedCopiesRoleTrustAndOrdinaryLookAlikes(t *testing.T) {
	type d = map[string]any
	const home, other = "112233445566", "998877665544"
	const mine = "arn:aws:iam::" + home + ":user/dana"
	policy := func(accounts ...string) string {
		list := ""
		for i, account := range accounts {
			if i > 0 {
				list += ","
			}
			list += `"arn:aws:iam::` + account + `:root"`
		}
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[` + list + `]},"Action":"sts:AssumeRole"}]}`
	}
	trust := func(details d) line { return line{kind: "config_change", details: details} }
	for _, c := range []struct {
		name  string
		lines []line
		want  map[string]int
	}{
		{"words after the call name", []line{{kind: "config_change", details: d{"resource": "snapshot:orders-1", "action": "ModifyDBClusterSnapshotAttribute restore", "new_value": "now shared with a third-party account"}}},
			map[string]int{"HIGH cloud_disk_shared": 1}},
		{"command line spelling", []line{{kind: "audit_log", details: d{"action": "rds modify-db-snapshot-attribute", "resource": "s", "new_value": "shared with account " + other}}},
			map[string]int{"MEDIUM cloud_disk_shared": 1}},
		{"sharing taken back", []line{{kind: "config_change", details: d{"resource": "s", "action": "ModifyDBSnapshotAttribute restore", "new_value": "no longer shared with external account " + other}}},
			map[string]int{}},
		{"own second account", []line{{kind: "config_change", details: d{"resource": "s", "resource_type": "ebs_snapshot", "action": "modify", "new_value": "shared with another account of the same organization"}}},
			map[string]int{"LOW cloud_disk_shared": 1}},

		{"outside account in the policy, then used", []line{
			trust(d{"resource": "arn:aws:iam::" + home + ":role/billing-admin", "action": "UpdateAssumeRolePolicy", "user": mine, "request": d{"roleName": "billing-admin", "policyDocument": policy(home, other)}}),
			{kind: "audit_log", details: d{"action": "sts:AssumeRole", "user": "arn:aws:iam::" + other + ":user/z", "request": d{"roleArn": "arn:aws:iam::" + home + ":role/billing-admin"}}}},
			map[string]int{"HIGH role_trust_opened": 1, "CRITICAL role_trust_used": 1}},
		{"old and new value of a plain role", []line{trust(d{"resource": "role/reader", "resource_type": "iam_role", "action": "Update trust relationship", "old_value": policy(home), "new_value": policy(home, other), "user": "ops"})},
			map[string]int{"MEDIUM role_trust_opened": 1}},
		{"opened for any account", []line{trust(d{"resource": "role/reader", "action": "UpdateAssumeRolePolicy", "user": mine, "policy_document": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`})},
			map[string]int{"CRITICAL role_trust_opened": 1}},
		{"a service and the own account", []line{trust(d{"resource": "role/reader", "action": "UpdateAssumeRolePolicy", "user": mine,
			"policy_document": `{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com","AWS":"arn:aws:iam::` + home + `:root"},"Action":"sts:AssumeRole"}]}`})},
			map[string]int{}},
		{"outside account taken away", []line{trust(d{"resource": "role/reader", "resource_type": "iam_role", "action": "UpdateAssumeRolePolicy", "old_value": "trusts " + home + " and " + other, "new_value": "trusts " + home})},
			map[string]int{}},
		{"account not known to be foreign", []line{trust(d{"resource": "role/reader", "action": "UpdateAssumeRolePolicy", "new_value": "trusts " + home})},
			map[string]int{"LOW role_trust_opened": 1}},
		{"refused change", []line{trust(d{"resource": "role/admin", "action": "UpdateAssumeRolePolicy", "user": mine, "error_code": "AccessDenied", "new_value": "trusts " + other})},
			map[string]int{}},

		{"web site in words", []line{trust(d{"resource": "s3://docs-website", "resource_type": "s3_bucket", "action": "PutBucketPolicy", "public_access": true, "new_value": "anyone can read the files, static hosting"})},
			map[string]int{"LOW public_bucket": 1}},
		{"web site that may be written", []line{trust(d{"resource": "docs-website", "action": "PutBucketPolicy", "public_access": true, "new_value": "public read and write"})},
			map[string]int{"CRITICAL public_bucket": 1, "CRITICAL security_degradation": 1}},
		{"customer files called read only", []line{trust(d{"resource": "www-customer-exports", "action": "PutBucketPolicy", "public_access": true, "new_value": "public read of objects"})},
			map[string]int{"CRITICAL public_bucket": 1, "CRITICAL security_degradation": 1}},

		{"example key from the manual", []line{{kind: "secret_detected", details: d{"secret_type": "aws_access_key", "file": "t.ini", "finding": "AKIAI44QH8DHBEXAMPLE (from the manual)"}}},
			map[string]int{"LOW secret_example": 1}},
		{"real key beside the example", []line{{kind: "secret_detected", details: d{"secret_type": "aws_access_key", "finding": "AKIAIOSFODNN7EXAMPLE and AKIAQ3M7Z9T2W4R6Y8UB"}}},
			map[string]int{"CRITICAL secret_detected": 1}},
		{"real secret beside the example", []line{{kind: "secret_detected", details: d{"secret_type": "aws_secret_key", "content": "AKIAIOSFODNN7EXAMPLE q9Xc2LmV7pRt4KzN8bHs1WdF6gJy3aTe5uBn0CqM"}}},
			map[string]int{"CRITICAL secret_detected": 1}},
		{"only called an example", []line{{kind: "secret_detected", details: d{"secret_type": "aws_access_key", "finding": "AKIAQ3M7Z9T2W4R6Y8UB (documentation example value)"}}},
			map[string]int{"CRITICAL secret_detected": 1}},

		{"work list", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "pass_count": 80, "total_checks": 100, "fail_count": 20, "critical_count": 1}}},
			map[string]int{"LOW compliance_failure": 1}},
		{"work list about public systems", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "scope": "internet-facing servers", "pass_count": 80, "total_checks": 100, "fail_count": 20, "critical_count": 1}}},
			map[string]int{"MEDIUM compliance_failure": 1}},
		{"bad pass rate", []line{{kind: "compliance_scan", details: d{"framework": "CIS", "pass_count": 55, "total_checks": 100, "fail_count": 45, "critical_count": 1}}},
			map[string]int{"HIGH compliance_failure": 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := reports(t, c.lines...); fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
