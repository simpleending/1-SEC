package quantumcrypto

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
	"github.com/rs/zerolog"
)

// answers stands in for the network: one list of results for each server.
type answers map[string][]cryptoscan.Finding

func found(id, status, severity string) cryptoscan.Finding {
	return cryptoscan.Finding{ID: id, Title: id, Status: status, Severity: severity, Detail: "detail of " + id, Fix: "fix it"}
}

// scanner gives a module whose scans run only when the test says so.
func scanner(t *testing.T, dir string, a answers) (*Monitor, *capturingPipeline) {
	t.Helper()
	m, cp, err := startConfigured(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := newCryptoScan(map[string]any{"scan": map[string]any{"tls": []any{"a.test", "b.test"}, "files": []any{"usual"}}}, dir)
	if err != nil {
		t.Fatal(err)
	}
	scan.run = func(_ context.Context, kind string, target cryptoscan.Target) cryptoscan.Report {
		name := target.String()
		if kind == "files" {
			name = "this computer"
		}
		return cryptoscan.Report{Kind: kind, Target: name, Findings: a[name]}
	}
	close(scan.done)
	m.scan = scan
	return m, cp
}

func (cp *capturingPipeline) take() []*core.Alert {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := cp.alerts
	cp.alerts = nil
	return out
}

func TestScanTellsEachFindingOnce(t *testing.T) {
	dir := t.TempDir()
	up := found("tls-connection", cryptoscan.Pass, "")
	a := answers{
		"a.test:443": {up, found("cert-dates", cryptoscan.Fail, cryptoscan.Medium), found("tls-old-versions", cryptoscan.Fail, cryptoscan.Medium)},
		"b.test:443": {found("tls-connection", cryptoscan.NotKnown, "")},
	}
	m, cp := scanner(t, dir, a)
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 2 || got[0].Type != "cert_dates" || got[0].Severity != core.SeverityMedium || !got[0].ObservationOnly || !strings.Contains(got[0].Description, "a.test:443") {
		t.Fatalf("first run: %+v", got)
	}
	if s := m.CryptoScanStatus(); len(s.Unreachable) != 1 || s.Fail != 2 || s.Unknown != 1 || s.LastRun.IsZero() {
		t.Errorf("status %+v", s)
	}
	m.scanOnce(context.Background())
	// The same after a restart, and while the server gives no clear answer.
	m, cp = scanner(t, dir, a)
	m.scanOnce(context.Background())
	a["a.test:443"] = []cryptoscan.Finding{found("tls-connection", cryptoscan.NotKnown, "")}
	m.scanOnce(context.Background())
	a["a.test:443"] = []cryptoscan.Finding{up, found("cert-dates", cryptoscan.Fail, cryptoscan.Medium)}
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 0 {
		t.Fatalf("told again: %+v", got)
	}
	// Worse is news.
	a["a.test:443"][1].Severity = cryptoscan.High
	m.scanOnce(context.Background())
	a["a.test:443"][1].Severity = cryptoscan.Critical
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 2 || got[1].Severity != core.SeverityCritical {
		t.Fatalf("worse: %+v", got)
	}
	// Repaired, then bad again later.
	a["a.test:443"][1] = found("cert-dates", cryptoscan.Pass, "")
	m.scanOnce(context.Background())
	m, cp = scanner(t, dir, a)
	a["a.test:443"][1] = found("cert-dates", cryptoscan.Fail, cryptoscan.Medium)
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 1 {
		t.Fatalf("bad again: %+v", got)
	}
}

func TestScanTellsWhenHybridIsLost(t *testing.T) {
	never, had := found("tls-hybrid-exchange", cryptoscan.Fail, cryptoscan.Low), found("tls-hybrid-exchange", cryptoscan.Pass, "")
	a := answers{"a.test:443": {found("tls-connection", cryptoscan.Pass, ""), had}, "b.test:443": {found("tls-connection", cryptoscan.Pass, ""), never}}
	dir := t.TempDir()
	m, cp := scanner(t, dir, a)
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 1 || got[0].Severity != core.SeverityLow || got[0].Type != "tls_hybrid_exchange" {
		t.Fatalf("%+v", got)
	}
	a["a.test:443"][1] = found("tls-hybrid-exchange", cryptoscan.NotKnown, "")
	m.scanOnce(context.Background())
	m, cp = scanner(t, dir, a)
	a["a.test:443"][1] = never
	m.scanOnce(context.Background())
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 1 || got[0].Type != "hybrid_exchange_lost" || got[0].Severity != core.SeverityMedium {
		t.Fatalf("%+v", got)
	}
}

func TestScanOfFiles(t *testing.T) {
	var many []cryptoscan.Finding
	many = append(many, found("files-read", cryptoscan.Pass, ""))
	for i := range 30 {
		f := found("key-size", cryptoscan.Fail, cryptoscan.High)
		f.Object = filepath.Join("/keys", string(rune('a'+i)))
		many = append(many, f)
	}
	a := answers{"this computer": many}
	m, cp := scanner(t, t.TempDir(), a)
	m.scanOnce(context.Background())
	got := cp.take()
	if len(got) != maxFileAlerts || !strings.Contains(got[maxFileAlerts-1].Description, "20 more files") || got[0].Title != "Weak Key" {
		t.Fatalf("%d alerts: %+v", len(got), got[len(got)-1])
	}
	m.scanOnce(context.Background())
	a["this computer"] = many[:1] // all gone, so the check itself is gone too
	m.scanOnce(context.Background())
	if state, err := m.scan.readState(); err != nil || len(state.Failing) != 0 || len(cp.take()) != 0 {
		t.Errorf("%+v %v", state, err)
	}
}

func TestScanStateProblems(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "crypto-scan.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _ := scanner(t, dir, answers{})
	m.scanOnce(context.Background())
	if s := m.CryptoScanStatus(); !strings.Contains(s.Problem, "could not be read") {
		t.Errorf("%+v", s)
	}
	m, cp := scanner(t, filepath.Join(dir, "missing", "deeper"), answers{"a.test:443": {found("cert-dates", cryptoscan.Fail, cryptoscan.Critical)}})
	m.scanOnce(context.Background())
	if s := m.CryptoScanStatus(); !strings.Contains(s.Problem, "could not be saved") || len(cp.take()) != 1 {
		t.Errorf("%+v", s)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	m, cp = scanner(t, t.TempDir(), answers{"a.test:443": {found("cert-dates", cryptoscan.Fail, cryptoscan.Critical)}})
	m.scanOnce(stopped)
	if len(cp.take()) != 0 || !m.CryptoScanStatus().LastRun.IsZero() {
		t.Error("a stopped run was reported")
	}
}

func TestScanSettings(t *testing.T) {
	dir := t.TempDir()
	if s, err := newCryptoScan(map[string]any{}, dir); s != nil || err != nil {
		t.Fatal("the scan must be off by default")
	}
	for text, block := range map[string]any{
		"settings block":             []any{"a"},
		"needs a list":               map[string]any{"interval_hours": 5},
		"unknown":                    map[string]any{"tls": []any{"a.test"}, "intervall": 5},
		"1 to 720":                   map[string]any{"tls": []any{"a.test"}, "interval_hours": 0},
		"1 to 365":                   map[string]any{"tls": []any{"a.test"}, "expiring_days": 3.5},
		"scan.tls":                   map[string]any{"tls": "a.test"},
		"list of texts":              map[string]any{"tls": []any{5}},
		"is not a server, as in www": map[string]any{"tls": []any{"ftp://a.test"}},
		"as in server1":              map[string]any{"ssh": []any{"smtp://a.test"}},
		"full path":                  map[string]any{"files": []any{"keys"}},
		"ca_file":                    map[string]any{"tls": []any{"a.test"}, "ca_file": filepath.Join(dir, "none.pem")},
		"the limit is":               map[string]any{"ssh": make101()},
	} {
		if _, err := newCryptoScan(map[string]any{"scan": block}, dir); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: %v", text, err)
		}
	}
	s, err := newCryptoScan(map[string]any{"scan": map[string]any{"interval_hours": 12.0, "tls": []any{"a.test", "smtp://mail.test"}, "ssh": []any{"10.0.0.5:2222"}, "files": []any{"usual"}}}, dir)
	if err != nil || s.interval != 12*time.Hour || s.tls[1].StartTLS != "smtp" || s.tls[1].Port != 25 || s.ssh[0].Port != 2222 {
		t.Errorf("%+v %v", s, err)
	}
}

func make101() (out []any) {
	for range 101 {
		out = append(out, "a.test")
	}
	return out
}

func TestScanFindingEvents(t *testing.T) {
	m, cp, err := startConfigured(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	send := func(details map[string]any) {
		e := core.NewSecurityEvent("test", scanEventType, core.SeverityHigh, "x")
		e.Details = details
		_ = m.HandleEvent(e)
	}
	send(map[string]any{"check": "cert-key"}) // no target
	send(map[string]any{"target": "a", "check": "x\ny <b>"})
	send(map[string]any{"target": "a", "check": "cert-key", "detail": "RSA with 1024 bits"})
	send(map[string]any{"target": "a", "check": "cert-key", "detail": "RSA with 1024 bits"})
	if got := cp.take(); len(got) != 1 || got[0].Type != "cert_key" || !got[0].ObservationOnly {
		t.Errorf("%+v", got)
	}
}

// A start with a stopped context is how 1sec check reads the settings. It must
// not connect to anything.
func TestScanDoesNotRunWhenStopped(t *testing.T) {
	stopped, stop := context.WithCancel(context.Background())
	stop()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"scan": map[string]any{"tls": []any{"127.0.0.1:1"}}}}
	m := New()
	if err := m.Start(stopped, nil, makeCapturingPipeline().pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	_ = m.Stop()
	if !m.CryptoScanStatus().LastRun.IsZero() {
		t.Error("a scan ran")
	}
}

// The engine never sends an event back to the module that made it, so the
// module may not wait for its own event.
func TestScanAlertsWithARunningBus(t *testing.T) {
	m, cp := scanner(t, t.TempDir(), answers{"a.test:443": {found("tls-connection", cryptoscan.Pass, ""), found("cert-dates", cryptoscan.Fail, cryptoscan.High)}})
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, DataDir: t.TempDir(), Port: -1}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	m.bus = bus
	m.scanOnce(context.Background())
	m.scanOnce(context.Background())
	if got := cp.take(); len(got) != 1 || got[0].Type != "cert_dates" {
		t.Errorf("alerts %+v, want one", got)
	}
}
