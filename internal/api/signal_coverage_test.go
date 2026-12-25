package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDeclaredSignalCoverageOperatorWalk(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Server.APIKeys = []string{"operator-secret"}
	cfg.Sensors.Enabled = true
	cfg.Sensors.RequireSensorIngest = true
	cfg.Sensors.StateDir = t.TempDir()
	cfg.Bus.DataDir = t.TempDir()
	cfg.Bus.Port = -1
	cfg.Alerts.EnableConsole = false
	cfg.RustEngine.Enabled = false
	cfg.Collectors.Enabled = false
	cfg.Enforcement = nil
	cfg.Syslog.Enabled = false
	cfg.Archive.Enabled = false
	cfg.Logging.Level = "error"
	e, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Shutdown() })
	s := NewServer(e)
	const op = "operator-secret"
	const view = "/api/v1/sensors?coverage=signals&sensor=printer"
	grant := `{"id":"printer","host_id":"lab-printer","scopes":[{"module":"demo","type":"item"},{"module":"demo","type":"pulse"}],"expected_signals":[{"signal":{"module":"demo","type":"item"},"pulse":{"module":"demo","type":"pulse"},"cadence_seconds":15,"ttl_seconds":45,"owner_ref":"ops"}]}`
	w := sensorRequest(s, "POST", "/api/v1/sensors", op, grant)
	var enrolled struct{ Token string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &enrolled) != nil || enrolled.Token == "" {
		t.Fatalf("declare pre-authorized observation scopes: HTTP %d %s", w.Code, w.Body.String())
	}
	read := func(state string, acks int) {
		t.Helper()
		w := sensorRequest(s, "GET", view, op, "")
		var got struct {
			GrantState   string `json:"grant_state"`
			GrantProfile string `json:"grant_profile"`
			NextAction   string `json:"next_action"`
			Expected     int
			Rows         []struct {
				State              string
				BrokerAcknowledged int `json:"signal_broker_acknowledged"`
				Delivered          *uint64
				Next               string `json:"next_action"`
			}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Expected != 1 || len(got.Rows) != 1 || got.Rows[0].State != state || got.Rows[0].BrokerAcknowledged != acks || got.Rows[0].Delivered != nil || got.Rows[0].Next == "" {
			t.Fatalf("want %s/acks=%d, got HTTP %d %s", state, acks, w.Code, w.Body.String())
		}
		wantGrant, wantAction := "active", "inspect_signal_rows"
		if state == "revoked" {
			wantGrant, wantAction = "revoked", "review_grant"
		}
		if got.GrantState != wantGrant || got.GrantProfile != "observation_only" || got.NextAction != wantAction {
			t.Fatalf("grant metadata inconsistent with operator walk: %s", w.Body.String())
		}
		for _, secret := range []string{enrolled.Token, "do-not-display", "credential_id", "signing_key"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("non-projected field disclosed")
			}
		}
	}
	post := func(body string) {
		t.Helper()
		if got := sensorRequest(s, "POST", "/api/v1/events", enrolled.Token, body); got.Code != 202 {
			t.Fatalf("post: %d %s", got.Code, got.Body.String())
		}
	}
	read("unreported", 0)
	for _, path := range []string{view, "/api/v1/sensors?coverage=signals", "/api/v1/sensors?coverage=signals&sensor=other"} {
		if w := sensorRequest(s, "GET", path, enrolled.Token, ""); w.Code != 403 {
			t.Fatalf("sensor can inspect coverage at %s: %d", path, w.Code)
		}
	}
	if w := sensorRequest(s, "GET", "/api/v1/sensors?coverage=signals", op, ""); w.Code != 400 {
		t.Fatal("missing single-grant filter", w.Code)
	}
	if w := sensorRequest(s, "GET", "/api/v1/sensors?coverage=signals&sensor=absent", op, ""); w.Code != 404 {
		t.Fatal("absent grant", w.Code)
	}
	if w := sensorRequest(s, "POST", "/api/v1/events", enrolled.Token, `{"module":"demo","type":"not-enrolled"}`); w.Code != 403 {
		t.Fatal("out of scope accepted")
	}
	post(`{"module":"demo","type":"pulse","details":{"coverage_window":{"format":"unknown-v8","arbitrary":"do-not-display"}}}`)
	read("unconfirmed", 0)
	now := time.Now().UTC()
	sample := func(at time.Time, running bool, produced, dropped, backlog int) {
		post(fmt.Sprintf(`{"module":"demo","type":"pulse","details":{"tenant_id":"do-not-display","coverage_window":{"format":"1sec.signal-window.v1","end":%q,"running":%t,"produced":"%d","dropped":"%d","backlog":"%d"}}}`, at.Format(time.RFC3339Nano), running, produced, dropped, backlog))
	}
	sample(now.Add(-5*time.Second), true, 0, 0, 0)
	read("fresh_quiet", 0)
	sample(now.Add(-4*time.Second), true, 3, 1, 0)
	read("dropped", 0)
	sample(now.Add(-3*time.Second), false, 0, 0, 0)
	read("stopped", 0)
	sample(now.Add(-5*time.Second), true, 0, 0, 0)
	read("stopped", 0)
	post(`{"module":"demo","type":"item","details":{"delivered":999,"host":"do-not-display"}}`)
	read("stopped", 1)
	if w := sensorRequest(s, "POST", "/api/v1/sensors/printer/rotate", op, "{}"); w.Code != 200 {
		t.Fatal("rotate", w.Code)
	}
	read("unreported", 0)
	if w := sensorRequest(s, "POST", "/api/v1/sensors/printer/revoke", op, "{}"); w.Code != 200 {
		t.Fatal("revoke", w.Code)
	}
	read("revoked", 0)

	// An older observation-only enrollment has no denominator. Its stored
	// lifecycle still matters, but never becomes green coverage by itself.
	legacy := sensorRequest(s, "POST", "/api/v1/sensors", op, `{"id":"legacy","host_id":"lab-printer","scopes":[{"module":"demo","type":"item"}]}`)
	var old struct{ Token string }
	if legacy.Code != 201 || json.Unmarshal(legacy.Body.Bytes(), &old) != nil || old.Token == "" {
		t.Fatal("legacy grant fixture setup failed", legacy.Code)
	}
	const legacyView = "/api/v1/sensors?coverage=signals&sensor=legacy"
	if got := sensorRequest(s, "GET", legacyView, old.Token, ""); got.Code != 403 {
		t.Fatal("legacy ingest credential can read ledger", got.Code)
	}
	readLegacy := func(state, action string) {
		t.Helper()
		w := sensorRequest(s, "GET", legacyView, op, "")
		var ledger core.DeclaredSignalLedger
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &ledger) != nil || ledger.Expected != 0 || len(ledger.Rows) != 0 || ledger.Denominator != "no_denominator" || ledger.GrantState != state || ledger.GrantProfile != "observation_only" || ledger.NextAction != action {
			t.Fatalf("legacy ledger metadata missing or misleading: HTTP %d %s", w.Code, w.Body.String())
		}
		for _, secret := range []string{old.Token, "credential_id", "credential_hash", "signing_key"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("grant secret in legacy ledger")
			}
		}
	}
	readLegacy("active", "review_enrollment_profile")
	if got := sensorRequest(s, "POST", "/api/v1/sensors/legacy/revoke", op, "{}"); got.Code != 200 {
		t.Fatal("legacy revoke fixture", got.Code)
	}
	readLegacy("revoked", "review_grant")
}
