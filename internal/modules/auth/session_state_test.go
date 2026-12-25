package auth

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func startSessionState(t *testing.T, block any) (*Fortress, *capturingPipeline, error) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	module := cfg.Modules[ModuleName]
	module.Enabled, module.Settings = true, map[string]interface{}{}
	if block != nil {
		module.Settings["session_state"] = block
	}
	cfg.Modules[ModuleName] = module
	f := New()
	err := f.Start(context.Background(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = f.Stop() })
	return f, cp, err
}

func sessionEvent(kind, session, id, name string, at time.Time) *core.SecurityEvent {
	e := core.NewSecurityEvent("okta", kind, core.SeverityInfo, "report")
	e.ObservationOnly = true
	e.Details["session_id"], e.Details["user_id"], e.Details["username"] = session, id, name
	if !at.IsZero() {
		e.Details["event_time"] = at.UTC().Format(time.RFC3339Nano)
	}
	return e
}

func (cp *capturingPipeline) countType(kind string) (n int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Type == kind {
			n++
		}
	}
	return n
}

func TestSessionStateReuseAfterEnd(t *testing.T) {
	f, cp, err := startSessionState(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Minute)
	const secret = "session-secret-value"
	_ = f.HandleEvent(sessionEvent("auth_success", secret, "u1", "ana", t0))
	_ = f.HandleEvent(sessionEvent("logout", secret, "u1", "ana", t0.Add(10*time.Second)))
	_ = f.HandleEvent(sessionEvent("session_activity", secret, "u1", "ana", t0.Add(5*time.Second)))
	if cp.countType("session_used_after_end") != 0 {
		t.Fatal("a late report of earlier use raised an alert")
	}
	_ = f.HandleEvent(sessionEvent("session_activity", secret, "u1", "ana", t0.Add(11*time.Second)))
	_ = f.HandleEvent(sessionEvent("session_activity", secret, "u1", "ana", t0.Add(12*time.Second)))
	if cp.countType("session_used_after_end") != 1 {
		t.Fatalf("want one alert, got %d", cp.countType("session_used_after_end"))
	}
	for _, a := range cp.alerts {
		if !a.ObservationOnly || strings.Contains(a.Description, secret) {
			t.Fatal("alert gained authority or shows the session ID")
		}
	}
	_ = f.HandleEvent(sessionEvent("session_activity", "other-session", "u1", "ana", time.Time{}))
	status := f.SessionStateStatus()
	if !status.Enabled || status.Tracked != 2 || status.UsedAfterEnd != 1 || cp.countType("session_used_after_end") != 1 {
		t.Fatalf("status %+v", status)
	}
}

func TestSessionStateDifferentUser(t *testing.T) {
	f, cp, err := startSessionState(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	send := func(kind, id, name string) { _ = f.HandleEvent(sessionEvent(kind, "s", id, name, time.Time{})) }
	send("auth_success", "u1", "Ana")
	send("session_activity", "u1", "ana.new") // renamed, same ID
	send("session_activity", "", "ana")
	if cp.countType("session_user_conflict") != 0 {
		t.Fatal("one user reported as two")
	}
	send("session_activity", "u2", "bo")
	send("session_activity", "u2", "bo")
	send("logout", "u2", "bo") // must not end another user's session
	send("session_activity", "u1", "ana")
	if cp.countType("session_user_conflict") != 1 || cp.countType("session_used_after_end") != 0 {
		t.Fatalf("conflicts %d, reuse %d", cp.countType("session_user_conflict"), cp.countType("session_used_after_end"))
	}
	// Another organization can use the same session ID.
	e := sessionEvent("session_activity", "s", "u3", "cy", time.Time{})
	e.Details["tenant_id"] = "other"
	_ = f.HandleEvent(e)
	if cp.countType("session_user_conflict") != 1 {
		t.Fatal("two tenants were joined")
	}
}

func TestSessionStateClearedForUser(t *testing.T) {
	f, cp, err := startSessionState(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Minute)
	for i, user := range []string{"u1", "u1", "u2"} {
		_ = f.HandleEvent(sessionEvent("auth_success", fmt.Sprint("s", i), user, user, t0))
	}
	clear := sessionEvent("logout", "", "u1", "u1", t0.Add(time.Second))
	clear.Details["session_scope"] = "all"
	_ = f.HandleEvent(clear)
	for i, user := range []string{"u1", "u1", "u2"} {
		_ = f.HandleEvent(sessionEvent("session_activity", fmt.Sprint("s", i), user, user, t0.Add(2*time.Second)))
	}
	if cp.countType("session_used_after_end") != 2 {
		t.Fatalf("got %d alerts, want the two cleared sessions", cp.countType("session_used_after_end"))
	}
}

func TestSessionStateBoundsExpiryAndMissingInput(t *testing.T) {
	f, cp, err := startSessionState(t, map[string]interface{}{"enabled": true, "max_sessions": 5, "expiry_minutes": 1})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_ = f.HandleEvent(sessionEvent("auth_success", fmt.Sprint("s", i), "u", "u", time.Time{}))
	}
	_ = f.HandleEvent(sessionEvent("auth_success", "", "u", "u", time.Time{}))
	_ = f.HandleEvent(sessionEvent("auth_success", "x", "", "unknown", time.Time{}))
	_ = f.HandleEvent(sessionEvent("auth_success", strings.Repeat("x", maxSessionLabel+1), "u", "u", time.Time{}))
	if s := f.SessionStateStatus(); s.Tracked != 5 || s.Evicted != 45 || s.Unidentified != 3 {
		t.Fatalf("status %+v", s)
	}
	_ = f.HandleEvent(sessionEvent("logout", "s49", "u", "u", time.Time{}))
	state := f.observations.sessionState
	for _, rec := range state.sessions.Values() {
		rec.lastSeen = time.Now().Add(-2 * time.Minute)
	}
	_ = f.HandleEvent(sessionEvent("session_activity", "s49", "u", "u", time.Now().Add(time.Second)))
	if cp.countType("session_used_after_end") != 0 {
		t.Fatal("expired state was still used")
	}
}

func TestSessionStateOffByDefaultAndValidated(t *testing.T) {
	for _, block := range []any{nil, map[string]interface{}{"enabled": false}} {
		f, cp, err := startSessionState(t, block)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"auth_success", "logout", "session_activity", "session_activity"} {
			_ = f.HandleEvent(sessionEvent(kind, "s", "u", "u", time.Time{}))
		}
		if cp.count() != 0 || f.SessionStateStatus() != (SessionStateStatus{}) {
			t.Fatal("session state ran without being enabled")
		}
	}
	for _, block := range []any{true, map[string]interface{}{}, map[string]interface{}{"enabled": "yes"},
		map[string]interface{}{"enabled": true, "max_sessions": 0}, map[string]interface{}{"enabled": true, "expiry_minutes": 1.5},
		map[string]interface{}{"enabled": true, "max_sessions": maxStateSessions + 1}} {
		if _, _, err := startSessionState(t, block); err == nil {
			t.Errorf("accepted %v", block)
		}
	}
}

func TestSessionStateWithoutSourceTimesUsesReceiptOrder(t *testing.T) {
	f, cp, err := startSessionState(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"session_activity", "logout", "session_activity"} {
		_ = f.HandleEvent(sessionEvent(kind, "s", "u", "u", time.Time{}))
	}
	if cp.countType("session_used_after_end") != 1 {
		t.Fatal("use right after the end was missed")
	}
}
