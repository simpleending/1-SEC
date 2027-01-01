package collect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
	"github.com/rs/zerolog"
)

// everything runs all modules, as the engine does, and returns what was alerted
// from medium upwards, as "type" with the description of the first one.
func everything(t *testing.T, events []*core.SecurityEvent) map[string]string {
	t.Helper()
	loud := map[string]string{}
	for _, a := range alertsOf(t, events) {
		if _, ok := loud[a.Type]; !ok && a.Severity >= core.SeverityMedium {
			loud[a.Type] = a.Description
		}
	}
	return loud
}

// alertsOf returns every alert of all modules, in order.
func alertsOf(t *testing.T, events []*core.SecurityEvent) (alerts []*core.Alert) {
	t.Helper()
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) { alerts = append(alerts, a) })
	modules := builtin.New()
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{}}
	for _, m := range modules {
		cfg.Modules[m.Name()] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}}
	}
	for _, m := range modules {
		if err := m.Start(t.Context(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		defer m.Stop()
	}
	for _, event := range events {
		event.Source = "collector:fixture"
		for _, m := range modules {
			if types := m.EventTypes(); types == nil || slices.Contains(types, event.Type) {
				_ = m.HandleEvent(event)
			}
		}
	}
	return alerts
}

func trail(t *testing.T, service, name, more string) *core.SecurityEvent {
	t.Helper()
	line := `{"eventVersion":"1.11","eventName":"` + name + `","eventSource":"` + service + `.amazonaws.com","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.50","userAgent":"aws-cli/2.31.0","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/deploy"},"eventCategory":"Management"` + more + `}`
	var raw map[string]any
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		t.Fatal(err, line)
	}
	return NewJSONLogCollector("fixture", "fixture").classifyAndBuild(raw)
}

func TestCloudTrailThroughTheModules(t *testing.T) {
	asks := func(format string, args ...any) string {
		return `,"requestParameters":{` + fmt.Sprintf(format, args...) + `}`
	}
	t.Run("many secrets are many", func(t *testing.T) {
		events := []*core.SecurityEvent{trail(t, "sts", "GetCallerIdentity", `,"readOnly":true`), trail(t, "secretsmanager", "ListSecrets", `,"readOnly":true`)}
		for i := range 64 {
			events = append(events, trail(t, "secretsmanager", "GetSecretValue", `,"readOnly":true`+asks(`"secretId":"prod/app-%d"`, i)))
		}
		got := everything(t, events)
		if got["cloud_secrets_read"] == "" || got["rapid_config_changes"] != "" || got["rate_limit"] != "" {
			t.Errorf("got %v", got)
		}
	})
	t.Run("files locked with a foreign key name the bucket", func(t *testing.T) {
		var events []*core.SecurityEvent
		for i := range 60 {
			events = append(events, trail(t, "s3", "CopyObject", asks(`"bucketName":"ledger-archive","key":"2026/%d.parquet","x-amz-server-side-encryption-customer-algorithm":"AES256"`, i)+
				fmt.Sprintf(`,"readOnly":false,"managementEvent":false,"resources":[{"type":"AWS::S3::Object","ARN":"arn:aws:s3:::ledger-archive/2026/%d.parquet"},{"type":"AWS::KMS::Key","ARN":"arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"}]`, i)))
		}
		got := everything(t, events)
		if !strings.Contains(got["cloud_ransom"], "ledger-archive/") {
			t.Errorf("got %v", got)
		}
	})
	for name, filter := range map[string]string{"empty filter": `"Filter":{},`, "no prefix at all": ``, "empty prefix": `"Filter":{"Prefix":""},`} {
		t.Run("everything deleted soon, "+name, func(t *testing.T) {
			got := everything(t, []*core.SecurityEvent{trail(t, "s3", "PutBucketLifecycle", asks(`"bucketName":"ledger-archive","LifecycleConfiguration":{"Rule":{%s"ID":"a","Status":"Enabled","Expiration":{"Days":1}}}`, filter))})
			if !strings.Contains(got["cloud_deletion_planned"], "ledger-archive") {
				t.Errorf("got %v", got)
			}
		})
	}
	t.Run("old files of one folder deleted", func(t *testing.T) {
		got := everything(t, []*core.SecurityEvent{
			trail(t, "s3", "PutBucketLifecycle", asks(`"bucketName":"ledger","LifecycleConfiguration":{"Rule":[{"Filter":{"Prefix":"tmp/"},"Status":"Enabled","Expiration":{"Days":1}},{"Filter":{},"Status":"Enabled","Expiration":{"Days":400}}]}`)),
			trail(t, "s3", "PutBucketLifecycle", asks(`"bucketName":"ledger","LifecycleConfiguration":{"Rule":{"Filter":{"And":{"Prefix":"cache/","Tag":{"Key":"a","Value":"b"}}},"Status":"Enabled","Expiration":{"Days":1}}}`)),
			trail(t, "s3", "PutBucketLifecycle", asks(`"bucketName":"ledger","LifecycleConfiguration":{"Rule":{"Status":"Disabled","Expiration":{"Days":1}}}`)),
		})
		if len(got) != 0 {
			t.Errorf("got %v", got)
		}
	})
	t.Run("an ordinary hour", func(t *testing.T) {
		var events []*core.SecurityEvent
		for i := range 125 {
			events = append(events,
				trail(t, "ec2", "DescribeSecurityGroups", `,"readOnly":true`),
				trail(t, "s3", "GetObject", `,"readOnly":true,"managementEvent":false`+asks(`"bucketName":"app","key":"a/%d"`, i%7)),
				trail(t, "iam", "ListAttachedRolePolicies", `,"readOnly":true`+asks(`"roleName":"web"`)),
				trail(t, "sts", "AssumeRole", `,"readOnly":true`+asks(`"roleArn":"arn:aws:iam::111122223333:role/web"`)),
				trail(t, "kms", "Decrypt", `,"readOnly":true,"resources":[{"ARN":"arn:aws:kms:eu-west-1:111122223333:key/a"}]`),
				trail(t, "logs", "CreateLogStream", asks(`"logGroupName":"/aws/lambda/a","logStreamName":"s%d"`, i)),
				trail(t, "ssm", "UpdateInstanceInformation", asks(`"instanceId":"i-0abc"`)),
				trail(t, "s3", "PutObject", `,"managementEvent":false`+asks(`"bucketName":"app","key":"state.json"`)),
				trail(t, "ec2", "CreateTags", asks(`"resourcesSet":{"items":[{"resourceId":"i-%d"}]}`, i)),
			)
		}
		if got := everything(t, events); len(got) != 0 {
			t.Errorf("got %v", got)
		}
	})
}

func TestCloudTrailNamesTheThing(t *testing.T) {
	for _, c := range []struct{ service, more, want string }{
		{"rds", `,"requestParameters":{"dBSnapshotIdentifier":"nightly","attributeName":"restore"}`, "nightly"},
		{"lambda", `,"requestParameters":{"functionName":"f"}`, "f"},
		{"iam", `,"requestParameters":{"userName":"b","policyArn":"arn:aws:iam::aws:policy/x"}`, "b"},
		{"ec2", `,"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-1"},{"instanceId":"i-2"}]}}`, "i-1,i-2"},
		{"ec2", `,"requestParameters":{"instancesSet":{"items":[{"imageId":"ami-1"}]}},"responseElements":{"instancesSet":{"items":[{"instanceId":"i-9"}]}}`, "i-9"},
		{"kms", `,"resources":[{"ARN":"arn:aws:kms:eu-west-1:1:key/k"}]`, "arn:aws:kms:eu-west-1:1:key/k"},
		{"ec2", ``, ""},
	} {
		event := trail(t, c.service, "ModifyThing", c.more)
		if got, _ := event.Details["resource"].(string); got != c.want || event.Details["service"] != c.service+".amazonaws.com" {
			t.Errorf("%s %s: resource %q, want %q", c.service, c.more, got, c.want)
		}
	}
}

func TestClusterReadsAreNotChangesOrVisits(t *testing.T) {
	var events []*core.SecurityEvent
	for i := range 1200 {
		var raw map[string]any
		line := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"watch","sourceIPs":["10.0.0.2"],"user":{"username":"system:kube-scheduler"},"objectRef":{"resource":"pods","name":"p%d"}}`, i)
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatal(err)
		}
		event := NewJSONLogCollector("fixture", "fixture").classifyAndBuild(raw)
		if event.Type != "audit_log" {
			t.Fatalf("a watch is %s", event.Type)
		}
		events = append(events, event)
	}
	if got := everything(t, events); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestSysmonProcessAccessReachesTheLsassRule(t *testing.T) {
	open := func(source, target, rights, trace string) string {
		data, _ := json.Marshal(map[string]any{"SourceName": "Microsoft-Windows-Sysmon", "EventID": 10, "Hostname": "PC1",
			"SourceImage": source, "TargetImage": target, "GrantedAccess": rights, "CallTrace": trace, "SourceProcessId": "77"})
		return string(data)
	}
	const lsass = `C:\Windows\system32\lsass.exe`
	const trace = `C:\Windows\SYSTEM32\ntdll.dll+9d4c4|C:\Windows\System32\KERNELBASE.dll+2c13e`
	for name, c := range map[string]struct {
		line string
		want int
	}{
		"a program of a user":           {open(`C:\Users\a\AppData\Local\Temp\x.exe`, lsass, "0x1010", trace), 1},
		"all rights":                    {open(`C:\Windows\System32\rundll32.exe`, lsass, "0x1FFFFF", trace+`|C:\Windows\System32\dbgcore.DLL+1`), 1},
		"system program, injected code": {open(`C:\Windows\System32\svchost.exe`, lsass, "0x1410", trace+`|UNKNOWN(0000021A)`), 1},
		"system name, other folder":     {open(`C:\Temp\svchost.exe`, lsass, "0x1410", trace), 1},
		"installed scanner":             {open(`C:\Program Files\Scanner\scan.exe`, lsass, "0x1410", trace), 1},
		"system program":                {open(`C:\Windows\system32\wininit.exe`, lsass, "0x1FFFFF", trace), 0},
		"only asks whether it runs":     {open(`C:\Program Files\A\a.exe`, lsass, "0x1000", trace), 0},
		"another process":               {open(`C:\Temp\x.exe`, `C:\Windows\explorer.exe`, "0x1FFFFF", trace), 0},
	} {
		t.Run(name, func(t *testing.T) {
			events, ok := endpointReader("sysmon").read(c.line)
			if !ok || len(events) != c.want {
				t.Fatalf("%d events, ok=%v", len(events), ok)
			}
			if c.want == 0 {
				return
			}
			module := ransomware.New()
			alerts := startModule(t, module, map[string]interface{}{})
			if err := module.HandleEvent(events[0]); err != nil {
				t.Fatal(err)
			}
			if got := alertTypes(alerts); got["lsass_access"] != 1 {
				t.Errorf("alerts %v", got)
			}
			want := core.SeverityCritical
			if name == "installed scanner" {
				want = core.SeverityMedium // scanners of other makers look there too
			}
			if got := alerts.GetAlerts(core.SeverityInfo, 1)[0].Severity; got != want {
				t.Errorf("%s, want %s", got, want)
			}
		})
	}
}

func TestTetragonReadOfBuildMemoryReachesTheBuildChecks(t *testing.T) {
	read := func(parent, path string) string {
		return `{"process_kprobe":{"process":{"pid":7,"binary":"/usr/bin/python3","arguments":"/tmp/a.py"},"parent":{"binary":"` + parent + `"},"policy_name":"file-reads","args":[{"file_arg":{"path":"` + path + `"}}]},"node_name":"k1"}`
	}
	for _, c := range []struct {
		line string
		want int
	}{
		{read("/home/runner/bin/Runner.Worker", "/proc/412/mem"), 2},
		{read("/usr/bin/bash", "/proc/412/mem"), 1},
		{read("/home/runner/bin/Runner.Worker", "/proc/412/status"), 1},
	} {
		events, ok := endpointReader("tetragon").read(c.line)
		if !ok || len(events) != c.want {
			t.Fatalf("%s: %d events, ok=%v", c.line, len(events), ok)
		}
		if c.want == 2 {
			module := supplychain.New()
			alerts := startModule(t, module, map[string]interface{}{})
			if err := module.HandleEvent(events[1]); err != nil {
				t.Fatal(err)
			}
			if got := alertTypes(alerts); got["cicd_secret_exposure"] != 1 {
				t.Errorf("alerts %v", got)
			}
		}
	}
}

func TestOktaAccountChangesSayWhichOne(t *testing.T) {
	for _, kind := range []string{"user.mfa.factor.activate", "user.mfa.factor.reset_all", "user.account.reset_password"} {
		entry := oktaLogEntry{UUID: "u", EventType: kind, Actor: oktaParty{ID: "a", Type: "User", AlternateID: "admin@example.com"},
			Target: []oktaParty{{ID: "t", Type: "User", AlternateID: "ana@example.com"}}}
		entry.Outcome.Result = "SUCCESS"
		event := NewOktaCollector("example.okta.com", "").buildEvent(&entry, time.Now(), map[string]bool{})
		if event.Details["action"] != kind || event.Details["actor"] != "admin@example.com" || event.Details["username"] != "ana@example.com" {
			t.Errorf("%s: %v", kind, event.Details)
		}
	}
}
