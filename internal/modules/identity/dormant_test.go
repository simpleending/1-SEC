package identity

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// use is a sign-in that was this many days ago. Without an ID it comes from the
// sign-in log of a computer.
func use(daysAgo int, id, name string, details ...string) *core.SecurityEvent {
	event := account("auth_success", id, name, "")
	event.Details["event_time"] = time.Now().Add(-time.Duration(daysAgo) * day).UTC().Format(time.RFC3339)
	if id == "" {
		event.Details[core.LogKind] = "auth"
	}
	for i := 0; i < len(details); i += 2 {
		if details[i] == "type" {
			event.Type = details[i+1]
			continue
		}
		event.Details[details[i]] = details[i+1]
	}
	return event
}

func TestUnusedAccountWakesUp(t *testing.T) {
	// Somebody else signs in every few days, so the source was read.
	busy := func(from int, events ...*core.SecurityEvent) []*core.SecurityEvent {
		all := []*core.SecurityEvent{events[0]}
		for d := from - 5; d > 0; d -= 5 {
			all = append(all, use(d, "id-9", "colleague"))
		}
		return append(all, events[1:]...)
	}
	for name, tc := range map[string]struct {
		events []*core.SecurityEvent
		days   any
		want   string
	}{
		"after 100 days":             {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana")), nil, "MEDIUM dormant_account_active"},
		"on a Linux computer":        {busy(100, use(100, "", "ana"), use(0, "", "ana")), nil, "MEDIUM dormant_account_active"},
		"by a session":               {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana", "type", "session_activity", "action", "open_app")), nil, "MEDIUM dormant_account_active"},
		"administrator by role":      {busy(100, use(100, "id-1", "ana"), use(90, "id-1", "ana", "type", "role_change", "new_role", "Super administrator"), use(0, "id-1", "ana")), nil, "HIGH dormant_account_active"},
		"administrator by settings":  {busy(100, use(100, "id-1", "boss"), use(0, "id-1", "boss")), nil, "HIGH dormant_account_active"},
		"account of a program":       {busy(100, use(100, "id-1", "svc-backup"), use(0, "id-1", "svc-backup")), nil, "HIGH dormant_account_active"},
		"own limit":                  {busy(40, use(40, "id-1", "ana"), use(0, "id-1", "ana")), 30, "MEDIUM dormant_account_active"},
		"made long ago, never used":  {busy(100, use(100, "id-1", "ana", "type", "user_created"), use(0, "id-1", "ana")), nil, "MEDIUM dormant_account_active"},
		"the log was not read":       {[]*core.SecurityEvent{use(100, "id-1", "ana"), use(0, "id-1", "ana")}, nil, "LOW dormant_account_active"},
		"told once":                  {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana"), use(0, "id-1", "ana")), nil, "MEDIUM dormant_account_active"},
		"after a holiday":            {busy(60, use(60, "id-1", "ana"), use(0, "id-1", "ana")), nil, ""},
		"every month":                {busy(100, use(100, "id-1", "ana"), use(70, "id-1", "ana"), use(40, "id-1", "ana"), use(10, "id-1", "ana"), use(0, "id-1", "ana")), nil, ""},
		"first time ever":            {busy(100, use(0, "id-1", "ana")), nil, ""},
		"switched off":               {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana")), 0, ""},
		"another person, same name":  {busy(100, use(100, "id-1", "x"), use(0, "id-2", "ana")), nil, ""},
		"old session ends":           {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana", "type", "session_activity", "action", "close")), nil, ""},
		"session ends in auth.log":   {busy(100, use(100, "", "ana"), use(0, "", "ana", "type", "session_activity")), nil, ""},
		"profile is edited":          {busy(100, use(100, "id-1", "ana"), use(0, "id-1", "ana", "type", "user_updated", "action", "phone")), nil, ""},
		"new account, old name":      {busy(100, use(100, "", "ana"), use(0, "", "ana", "type", "user_created"), use(0, "", "ana")), nil, ""},
		"name without an ID":         {busy(100, use(100, "", "ana", core.LogKind, "x"), use(0, "", "ana", core.LogKind, "x")), nil, ""},
		"disabled: one alert only":   {busy(100, use(100, "id-1", "ana"), use(99, "id-1", "ana", "type", "user_updated", "action", "disabled"), use(0, "id-1", "ana")), nil, "CRITICAL offboarded_account_active"},
		"late report of an old time": {busy(100, use(100, "id-1", "ana"), use(20, "id-1", "ana")), nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			settings := map[string]any{"enabled": true}
			if tc.days != nil {
				settings["dormant_days"] = tc.days
			}
			m, cp, err := startLifecycle(t, settings)
			if err != nil {
				t.Fatal(err)
			}
			m.lifecycle.admins = map[string]bool{"boss": true}
			for _, event := range tc.events {
				_ = m.HandleEvent(event)
			}
			cp.mu.Lock()
			defer cp.mu.Unlock()
			var got []string
			for _, a := range cp.alerts {
				if a.Type != "privilege_escalation" {
					got = append(got, a.Severity.String()+" "+a.Type)
				}
			}
			if strings.Join(got, ", ") != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Linux tells Ana from ana. Every other source writes one person both ways.
func TestAccountsOfOneHostKeepTheirCase(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]any{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []*core.SecurityEvent{use(9, "", "ana"), use(8, "", "Ana"), use(7, "", "ana"), use(6, "id-1", "Bo"), use(5, "id-1", "bo")} {
		_ = m.HandleEvent(event)
	}
	if len(m.lifecycle.accounts) != 3 || len(cp.alerts) != 0 {
		t.Errorf("%d accounts, alerts %q", len(m.lifecycle.accounts), cp.lastText())
	}
}

func TestUnusedAccountIsKnownAfterARestart(t *testing.T) {
	settings := map[string]any{"enabled": true, "state_file": filepath.Join(t.TempDir(), "accounts.json")}
	m, _, err := startLifecycle(t, settings)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(use(120, "id-1", "ana"))
	_ = m.HandleEvent(use(119, "id-1", "ana", "type", "role_change", "new_role", "Super administrator"))
	for d := 115; d > 0; d -= 5 {
		_ = m.HandleEvent(use(d, "id-9", "colleague"))
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	m, cp, err := startLifecycle(t, settings)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(use(0, "id-1", "ana"))
	if cp.countType("dormant_account_active") != 1 || cp.alerts[0].Severity != core.SeverityHigh || !strings.Contains(cp.lastText(), "120 days") {
		t.Fatalf("got %q", cp.lastText())
	}
}

func TestDormantDaysSetting(t *testing.T) {
	for _, bad := range []any{-1, 3651, "90", 1.5, true} {
		if _, _, err := startLifecycle(t, map[string]any{"enabled": true, "dormant_days": bad}); err == nil || !strings.Contains(err.Error(), "dormant_days") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
