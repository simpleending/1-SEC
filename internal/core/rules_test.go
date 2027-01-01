package core

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func customRules(t *testing.T, text string) (*AlertPipeline, func() []*Alert) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "own.yml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewAlertPipeline(zerolog.Nop(), 1000)
	rules, err := LoadCustomRules(RulesConfig{Paths: []string{file}}, p, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	p.rules = rules
	return p, func() []*Alert { return p.GetAlerts(SeverityInfo, 1000) }
}

const shadowRule = `title: Password file copied
id: 11111111-2222-3333-4444-555555555555
description: Someone copied the password file.
level: high
tags: [attack.credential-access, attack.t1003.008]
falsepositives: [Backup programs]
logsource: {category: process_creation, product: linux}
detection:
  tool: {Image|endswith: [/cp, /scp]}
  file: {CommandLine|contains: /etc/shadow}
  condition: tool and file
`

func processStart(line, path string) *SecurityEvent {
	e := NewSecurityEvent("runtime_watcher", "process_start", SeverityInfo, "started")
	e.Source, e.Details["command_line"], e.Details["executable_path"], e.Details["process_name"] = "collector:falco", line, path, filepath.Base(path)
	return e
}

func TestOwnRuleRaisesOneAlert(t *testing.T) {
	p, alerts := customRules(t, shadowRule)
	p.rules.Check(processStart("cp /etc/hosts /tmp", "/usr/bin/cp"))
	p.rules.Check(processStart("cat /etc/shadow", "/usr/bin/cat"))
	if len(alerts()) != 0 {
		t.Fatal("ordinary commands raised an alert")
	}
	event := processStart("cp /etc/shadow /tmp/x --password=S3cretPass!", "/usr/bin/cp")
	p.CheckLocal(event)
	stored := *event // the copy on the bus has the same ID and no command line
	p.rules.Check(&stored)
	got := alerts()
	if len(got) != 1 {
		t.Fatalf("%d alerts", len(got))
	}
	a := got[0]
	if a.Module != "custom_rules" || a.Title != "Password file copied" || a.Severity != SeverityHigh || !a.ObservationOnly ||
		a.Metadata["techniques"] != "T1003.008" || a.Metadata["process_name"] != "cp" || !strings.Contains(a.Mitigations[0], "Backup programs") {
		t.Fatalf("%+v", a)
	}
	if line := a.Metadata["command_line"].(string); strings.Contains(line, "S3cret") || !strings.Contains(line, "/etc/shadow") {
		t.Fatalf("command shown as %q", line)
	}
	if event.Type != "process_start" || event.Module != "runtime_watcher" {
		t.Fatal("the event itself was changed")
	}
	if s := p.rules.Status(); s.Loaded != 1 || s.Matches != 1 || s.WithoutEvents != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestNameWithoutPathStillFits(t *testing.T) {
	p, alerts := customRules(t, shadowRule)
	e := processStart("scp /etc/shadow x:", "")
	e.Details["process_name"] = "scp"
	p.rules.Check(e)
	if len(alerts()) != 1 {
		t.Fatal("missed")
	}
}

func TestOneRuleCannotFloodAlerts(t *testing.T) {
	p, alerts := customRules(t, strings.Replace(shadowRule, "category: process_creation, product: linux", "category: process_creation", 1))
	for range 100 {
		p.rules.Check(processStart("cp /etc/shadow /tmp", "/usr/bin/cp"))
	}
	if s := p.rules.Status(); len(alerts()) != maxRuleAlerts || s.HeldBack != 100-maxRuleAlerts || s.Matches != 100 {
		t.Fatalf("%d alerts, %+v", len(alerts()), s)
	}
}

func TestRulesReadOriginalRecords(t *testing.T) {
	for name, c := range map[string]struct{ rule, raw, source string }{
		"cloud": {"logsource: {product: aws, service: cloudtrail}\ndetection:\n  s: {eventSource: iam.amazonaws.com, eventName: CreateUser, userIdentity.type: Root}\n  condition: s\n",
			`{"eventSource":"iam.amazonaws.com","eventName":"CreateUser","userIdentity":{"type":"Root"}}`, "collector:jsonlog"},
		"cluster": {"logsource: {category: application, product: kubernetes, service: audit}\ndetection:\n  s: {verb: create, objectRef.resource: secrets}\n  condition: s\n",
			`{"apiVersion":"audit.k8s.io/v1","verb":"create","objectRef":{"resource":"secrets"}}`, "collector:jsonlog"},
		"windows": {"logsource: {product: windows, service: security}\ndetection:\n  s: {EventID: 4720, TargetUserName|startswith: admin}\n  condition: s\n",
			`{"winlog":{"event_id":4720,"channel":"Security","event_data":{"TargetUserName":"Admin2"}}}`, "collector:jsonlog"},
		"sign-in log": {"logsource: {product: linux, service: sshd}\ndetection:\n  words: ['Invalid user oracle']\n  condition: words\n",
			"Jan  1 00:00:00 web01 sshd[42]: Invalid user oracle from 198.51.100.7 port 5", "collector:auth"},
	} {
		p, alerts := customRules(t, "title: T\n"+c.rule)
		e := NewSecurityEvent("x", "log_record", SeverityInfo, "")
		e.Source, e.RawData = c.source, []byte(c.raw)
		p.rules.Check(e)
		if len(alerts()) != 1 {
			t.Errorf("%s: %d alerts", name, len(alerts()))
		}
	}
}

func TestBuiltInMonitorNamesItsSystem(t *testing.T) {
	e := processStart("x", "/x")
	e.Source = "process_poll"
	want := map[string]string{"linux": "linux", "darwin": "macos", "windows": "windows"}[runtime.GOOS]
	if got := RuleEvent(e).Sources[1].Product; got != want {
		t.Fatalf("%q", got)
	}
}

func TestRuleSettings(t *testing.T) {
	for _, cfg := range []RulesConfig{{Paths: []string{filepath.Join(t.TempDir(), "none")}}, {Disable: []string{"x"}}} {
		if cfg.validate() == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	if r, err := LoadCustomRules(RulesConfig{}, nil, zerolog.Nop()); r != nil || err != nil {
		t.Fatal("no rules must mean no checks")
	}
	var none *CustomRules
	none.Check(NewSecurityEvent("a", "b", SeverityInfo, ""))
	if none.Status() != nil {
		t.Fatal("status without rules")
	}
}

// BenchmarkPublicRules needs a rule collection in SIGMA_RULES.
func BenchmarkPublicRules(b *testing.B) {
	dir := os.Getenv("SIGMA_RULES")
	if dir == "" {
		b.Skip("SIGMA_RULES is not set")
	}
	p := NewAlertPipeline(zerolog.Nop(), 10)
	rules, err := LoadCustomRules(RulesConfig{Paths: []string{dir}}, p, zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	for name, path := range map[string]string{"linux": "/usr/bin/rsync", "windows": `C:\Program Files\App\app.exe`} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				rules.Check(processStart(path+" --archive --delete /srv/data/ /mnt/backup/data/ "+strings.Repeat("--exclude cache ", 10), path))
			}
			b.ReportMetric(float64(rules.Status().Matches), "matches")
		})
	}
}

func TestPlainText(t *testing.T) {
	for text, want := range map[string]string{
		"  two\r\n lines\t":            "two lines",
		"invoice\u202egpj.exe":         "invoicegpj.exe",
		"\u2066a\u2069 \u200eb\u061c":  "a b",
		"red\u009b31m text\u0085 next": "red 31m text next",
		"one\u2028line":                "one line",
		"Zoë 価格 مرحبا می\u200cخواهم 👩\u200d💻": "Zoë 価格 مرحبا می\u200cخواهم 👩\u200d💻",
		"bad\xff byte":          "bad byte",
		strings.Repeat("ä", 50): strings.Repeat("ä", 40) + "...",
	} {
		if got := PlainText(text, 40); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
