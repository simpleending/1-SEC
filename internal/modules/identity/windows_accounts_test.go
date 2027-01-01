package identity

import (
	"strconv"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// accountRecord is what the Windows event reader makes of a change of an account.
func accountRecord(kind, address string, fields ...string) *core.SecurityEvent {
	e := core.NewSecurityEvent("collector", kind, core.SeverityInfo, "")
	e.Source, e.SourceIP, e.ObservationOnly = "collector:windows", address, true
	e.Details["windows_event_id"], e.Details["reported_by"] = "1", "windows"
	for i := 0; i+1 < len(fields); i += 2 {
		e.Details[fields[i]] = fields[i+1]
	}
	return e
}

func windowsAlerts(t *testing.T, events ...*core.SecurityEvent) []*core.Alert {
	t.Helper()
	cp := newCapPipeline()
	m := startedMonitor(t, cp.pipeline)
	for _, e := range events {
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.alerts
}

// The log gives no address for a session that began before the engine.
func TestPasswordResetWithoutAnAddress(t *testing.T) {
	reset := func(address string) *core.Alert {
		t.Helper()
		alerts := windowsAlerts(t, accountRecord("password_reset", address, "user_id", "anna", "username", "anna", "initiated_by", "helpdesk", "method", "admin console"))
		if len(alerts) != 1 {
			t.Fatalf("%d alerts", len(alerts))
		}
		return alerts[0]
	}
	for address, want := range map[string]core.Severity{"": core.SeverityMedium, "10.0.0.5": core.SeverityLow, "203.0.113.9": core.SeverityHigh} {
		a := reset(address)
		if a.Severity != want || strings.Contains(a.Description, "from .") {
			t.Errorf("from %q: %s %s", address, a.Severity, a.Description)
		}
		if a.Metadata["actor"] != "helpdesk" || a.Metadata["account"] != "anna" {
			t.Errorf("fields: %v", a.Metadata)
		}
	}
}

func TestNewAdministratorIsToldOnce(t *testing.T) {
	events := []*core.SecurityEvent{accountRecord("user_created", "", "user_id", "helper", "username", "helper", "created_by", "boss"),
		accountRecord("role_change", "", "user_id", "helper", "new_role", "Users", "granted_by", "boss"),
		accountRecord("role_change", "", "user_id", "helper", "new_role", "Administrators", "granted_by", "boss")}
	alerts := windowsAlerts(t, events...)
	if len(alerts) != 1 || alerts[0].Severity != core.SeverityHigh || !strings.Contains(alerts[0].Description, "helper") {
		t.Fatalf("%d alerts: %+v", len(alerts), alerts)
	}
	if m := alerts[0].Metadata; m["actor"] != "boss" || m["account"] != "helper" {
		t.Errorf("fields: %v", m)
	}
}

// New staff of two administrators is not one flood from an unknown place.
func TestManyNewAccountsWithoutAnAddress(t *testing.T) {
	made := func(by string, n int) (out []*core.SecurityEvent) {
		for i := range n {
			name := by + strconv.Itoa(i)
			out = append(out, accountRecord("user_created", "", "user_id", name, "username", name, "created_by", by))
		}
		return out
	}
	if got := windowsAlerts(t, append(made("anna", 8), made("ben", 8)...)...); len(got) != 0 {
		t.Errorf("eight accounts from each of two people: %s", got[0].Description)
	}
	got := windowsAlerts(t, made("anna", 30)...)
	if len(got) != 1 || got[0].Severity != core.SeverityMedium || !strings.Contains(got[0].Description, "anna") {
		t.Errorf("thirty accounts from one person: %d alerts %+v", len(got), got)
	}
}
