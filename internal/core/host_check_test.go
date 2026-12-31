package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/hostcheck"
	"github.com/rs/zerolog"
)

func TestScheduledHostCheckAlertsOnceWhenAPassFails(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HostCheck.Enabled = true
	path := filepath.Join(t.TempDir(), "host-check.json")
	start := func() *Engine {
		return &Engine{Config: cfg, Logger: zerolog.Nop(), Pipeline: NewAlertPipeline(zerolog.Nop(), 10)}
	}
	run := func(e *Engine, status ...string) {
		ids := []string{"firewall", "aslr"}
		var results []hostcheck.Result
		for i, s := range status {
			results = append(results, hostcheck.Result{ID: ids[i], Title: "Title " + ids[i], Status: s, Detail: "seen", Fix: "Do " + ids[i] + "."})
		}
		e.checkHostOnce(context.Background(), path, func(context.Context) []hostcheck.Result { return results })
	}

	e := start()
	run(e, "pass", "fail") // a setting that was never seen passing is not news
	if got := e.Pipeline.Count(); got != 0 {
		t.Fatal("first run alerted", got)
	}
	run(e, "unknown", "fail") // unknown keeps the last known state
	e = start()               // the state survives a restart
	run(e, "fail", "fail")
	alerts := e.Pipeline.GetAlerts(SeverityInfo, 10)
	if len(alerts) != 1 {
		t.Fatal("alerts", len(alerts))
	}
	a := alerts[0]
	if a.Module != hostcheck.AlertModule || !a.ObservationOnly || a.Severity != SeverityMedium ||
		!strings.Contains(a.Title, "firewall") || strings.Contains(a.Title+a.Description, "aslr") ||
		len(a.Mitigations) != 1 || a.Metadata["host_checks"].([]string)[0] != "firewall" {
		t.Fatalf("%+v", a)
	}
	run(e, "fail", "pass")
	if got := e.Pipeline.Count(); got != 1 {
		t.Fatal("repeated", got)
	}
	s := e.HostCheckStatus()
	if s.LastRun == nil || s.Pass != 1 || s.Fail != 1 || s.Unknown != 0 || s.Problem != "" {
		t.Fatalf("%+v", s)
	}

	// A stopped run changes nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before, _ := os.ReadFile(path)
	e.checkHostOnce(ctx, path, func(context.Context) []hostcheck.Result { return nil })
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("state changed")
	}

	// A damaged state file is said, not silently taken as all good.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(e, "fail", "fail")
	if s := e.HostCheckStatus(); s.Problem == "" || e.Pipeline.Count() != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestHostCheckSettings(t *testing.T) {
	dir := t.TempDir()
	load := func(text string) (*Config, error) {
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	cfg, err := load("logging:\n  level: info\n")
	if err != nil || cfg.HostCheck.Enabled {
		t.Fatal("it must be off by default", err)
	}
	if e := (&Engine{Config: cfg}); e.HostCheckStatus() != nil {
		t.Fatal("a status without a schedule")
	}
	if _, err := load("host_check:\n  every: 3\n"); err == nil {
		t.Fatal("an unknown setting was accepted")
	}
	for _, hours := range []int{-1, 721} {
		cfg.HostCheck.IntervalHours = hours
		if _, errs := cfg.Validate(); len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "host_check.interval_hours") {
			t.Fatal(hours, errs)
		}
		if err := validateEngineOptions(cfg); err == nil {
			t.Fatal("the engine accepted", hours)
		}
	}
}
