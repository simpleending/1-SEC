package cloudposture

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestCloudActions(t *testing.T) {
	type d = map[string]any
	for _, c := range []struct {
		name, kind string
		details    d
		want       string
	}{
		{"recording stopped", "audit_log", d{"action": "StopLogging"}, "HIGH cloud_logging_stopped"},
		{"recording stopped, CloudTrail", "config_change", d{"resource": "cloudtrail.amazonaws.com", "change_type": "StopLogging"}, "HIGH cloud_logging_stopped"},
		{"recording stopped, Google", "audit_log", d{"action": "google.logging.v2.ConfigServiceV2.DeleteSink"}, "HIGH cloud_logging_stopped"},
		{"recording stopped, Azure", "audit_log", d{"action": "Microsoft.Insights/diagnosticSettings/delete"}, "HIGH cloud_logging_stopped"},
		{"refused attempt", "audit_log", d{"action": "StopLogging", "error_code": "AccessDenied"}, ""},
		{"recording started", "audit_log", d{"action": "StartLogging"}, ""},
		{"trail listed", "audit_log", d{"action": "DescribeTrails"}, ""},

		{"administrator policy", "audit_log", d{"action": "AttachRolePolicy", "request": d{"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}, "HIGH cloud_admin_granted"},
		{"everything allowed", "audit_log", d{"action": "PutUserPolicy", "policy_document": `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`}, "HIGH cloud_admin_granted"},
		{"owner, Azure", "audit_log", d{"action": "Microsoft.Authorization/roleAssignments/write", "new_value": "roleDefinitionName: Owner"}, "HIGH cloud_admin_granted"},
		{"owner, Google", "audit_log", d{"action": "SetIamPolicy", "new_value": d{"role": "roles/owner", "members": []any{"user:a@b.example"}}}, "HIGH cloud_admin_granted"},
		{"read-only policy", "audit_log", d{"action": "AttachRolePolicy", "request": d{"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}, ""},
		{"administrator policy removed", "audit_log", d{"action": "DetachRolePolicy", "request": d{"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}, ""},

		{"bucket for everyone", "audit_log", d{"action": "PutBucketPolicy", "request": d{"bucketPolicy": d{"Statement": []any{d{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}}}}}, "HIGH public_bucket"},
		{"bucket for one account", "audit_log", d{"action": "PutBucketPolicy", "request": d{"bucketPolicy": d{"Statement": []any{d{"Principal": d{"AWS": "arn:aws:iam::111122223333:root"}}}}}}, ""},
		{"bucket flag", "config_change", d{"resource": "b", "resource_type": "s3_bucket", "action": "PutBucketAcl", "public_access": true}, "CRITICAL public_bucket"},
		{"database port opened", "config_change", d{"resource": "g", "resource_type": "network_security_group", "action": "securityRules/write", "ingress_cidr": "0.0.0.0/0", "port": "1433"}, "CRITICAL open_security_group"},
		{"database port closed", "config_change", d{"resource": "g", "resource_type": "security_group", "action": "RevokeSecurityGroupIngress", "ingress_cidr": "0.0.0.0/0", "port": "1433"}, ""},
		{"web port opened", "config_change", d{"resource": "g", "resource_type": "security_group", "action": "AuthorizeSecurityGroupIngress", "ingress_cidr": "0.0.0.0/0", "port": 443}, ""},
		{"database port for the office", "config_change", d{"resource": "g", "resource_type": "security_group", "action": "AuthorizeSecurityGroupIngress", "ingress_cidr": "203.0.113.8/32", "port": "5432"}, ""},

		{"disk shared", "audit_log", d{"action": "ModifySnapshotAttribute", "request": d{"createVolumePermission": d{"add": d{"items": []any{d{"userId": "999988887777"}}}}}}, "MEDIUM cloud_disk_shared"},
		{"disk for everyone", "audit_log", d{"action": "ModifySnapshotAttribute", "request": d{"createVolumePermission": d{"add": d{"items": []any{d{"group": "all"}}}}}}, "CRITICAL cloud_disk_shared"},
		{"disk no longer shared", "audit_log", d{"action": "ModifySnapshotAttribute", "request": d{"createVolumePermission": d{"remove": d{"items": []any{d{"userId": "999988887777"}}}}}}, ""},

		{"mining", "audit_log", d{"action": "RunInstances", "user": "a", "content": "xmrig -o stratum+tcp://pool.example:3333"}, "HIGH cloud_mining"},
		{"build machine", "audit_log", d{"action": "RunInstances", "user": "a", "region": "eu-west-1", "content": "docker run -d build-runner"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
			pipeline.AddHandler(func(a *core.Alert) { got = append(got, a.Severity.String()+" "+a.Type) })
			m := New()
			if err := m.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			e := core.NewSecurityEvent("test", c.kind, core.SeverityInfo, "x")
			e.Details = c.details
			if err := m.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			if s := strings.Join(got, ", "); s != c.want {
				t.Errorf("got %q, want %q", s, c.want)
			}
		})
	}
}

func TestMachinesInManyRegions(t *testing.T) {
	w := newRegionWatch()
	reports := 0
	for i := range 20 {
		if w.record("robot", fmt.Sprint("region-", i)) {
			reports++
		}
		if w.record("person", fmt.Sprint("region-", i%2)) {
			t.Fatal("two regions are normal")
		}
	}
	if reports != 1 {
		t.Errorf("%d reports, want 1", reports)
	}
}
