package apifortress

import (
	"context"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func outcomeRun(t *testing.T, settings map[string]interface{}, outcome string) ([]*core.Alert, *Fortress) {
	t.Helper()
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
	var alerts []*core.Alert
	pipeline.AddHandler(func(a *core.Alert) { alerts = append(alerts, a) })
	cfg := core.DefaultConfig()
	mod := cfg.Modules[ModuleName]
	mod.Settings = settings
	cfg.Modules[ModuleName] = mod
	m := New()
	if err := m.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop() })
	flagged := core.NewSecurityEvent("app", "http_request", core.SeverityInfo, "")
	flagged.Source, flagged.RequestID = "app", "req-1"
	flagged.Details["method"], flagged.Details["path"] = "POST", "/orders"
	flagged.Details["body"] = `{"is_admin":true}`
	// Request content that claims an outcome must have no effect.
	flagged.Details["enforcement_outcome"] = "blocked"
	report := core.NewSecurityEvent("app", "http_response", core.SeverityInfo, "")
	report.Source, report.RequestID = "gateway", "req-1"
	report.Details["status_code"] = 200
	if outcome != "" {
		report.Details["enforcement_outcome"] = outcome
	}
	for _, e := range []*core.SecurityEvent{flagged, report} {
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return alerts, m
}

func countType(alerts []*core.Alert, kind string) (n int) {
	for _, a := range alerts {
		if a.Type == kind {
			n++
		}
	}
	return n
}

func TestFlaggedRequestOutcome(t *testing.T) {
	on := map[string]interface{}{"outcome_sources": []interface{}{"gateway"}}
	alerts, m := outcomeRun(t, on, "allowed")
	if countType(alerts, "mass_assignment") == 0 || countType(alerts, "flagged_request_allowed") != 1 {
		t.Fatalf("allowed request not reported: %d alerts", len(alerts))
	}
	if s := m.OutcomeStatus(); s.Flagged != 1 || s.Allowed != 1 {
		t.Fatalf("status %+v", s)
	}
	alerts, m = outcomeRun(t, on, "blocked")
	if s := m.OutcomeStatus(); s.Blocked != 1 || countType(alerts, "flagged_request_allowed") != 0 {
		t.Fatalf("status %+v", s)
	}
	_, m = outcomeRun(t, on, "")
	if s := m.OutcomeStatus(); s.Pending != 1 {
		t.Fatalf("a request claim or bare status code settled the outcome: %+v", s)
	}
}

func TestOutcomeOffByDefaultAndStrict(t *testing.T) {
	alerts, m := outcomeRun(t, nil, "allowed")
	if m.outcomes != nil || m.OutcomeStatus().Enabled || countType(alerts, "flagged_request_allowed") != 0 {
		t.Fatal("outcome tracking ran without a setting")
	}
	cfg := core.DefaultConfig()
	mod := cfg.Modules[ModuleName]
	mod.Settings = map[string]interface{}{"outcome_sources": "gateway"}
	cfg.Modules[ModuleName] = mod
	if err := New().Start(context.Background(), nil, nil, cfg); err == nil {
		t.Fatal("invalid outcome_sources accepted")
	}
}
