package identity

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func startLifecycle(t *testing.T, block any) (*Monitor, *capPipeline, error) {
	t.Helper()
	cp := newCapPipeline()
	cfg := core.DefaultConfig()
	module := cfg.Modules[ModuleName]
	module.Enabled, module.Settings = true, map[string]interface{}{}
	if block != nil {
		module.Settings["account_lifecycle"] = block
	}
	cfg.Modules[ModuleName] = module
	m := New()
	err := m.Start(context.Background(), nil, cp.pipeline, cfg)
	if err == nil {
		t.Cleanup(func() { _ = m.Stop() })
	}
	return m, cp, err
}

func (cp *capPipeline) countType(kind string) (n int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Type == kind {
			n++
		}
	}
	return n
}

func (cp *capPipeline) lastText() string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.alerts) == 0 {
		return ""
	}
	return cp.alerts[len(cp.alerts)-1].Description
}

func account(kind, id, name, change string) *core.SecurityEvent {
	e := core.NewSecurityEvent("okta", kind, core.SeverityInfo, "report")
	e.ObservationOnly = true
	for key, value := range map[string]string{"user_id": id, "username": name, "mutation_type": change} {
		if value != "" {
			e.Details[key] = value
		}
	}
	return e
}

func TestLifecycleOffboardedAccountSurvivesRestartAndRename(t *testing.T) {
	settings := map[string]interface{}{"enabled": true, "state_file": filepath.Join(t.TempDir(), "state", "accounts.json")}
	m, cp, err := startLifecycle(t, settings)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(account("auth_success", "id-1", "Ana", ""))
	_ = m.HandleEvent(account("profile_updated", "id-1", "ana.lee", "")) // rename
	_ = m.HandleEvent(account("user_updated", "id-1", "ana.lee", "account_disabled"))
	if cp.count() != 0 {
		t.Fatalf("ordinary lifecycle raised %q", cp.lastText())
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}

	m, cp, err = startLifecycle(t, settings)
	if err != nil {
		t.Fatal(err)
	}
	if s := m.LifecycleStatus(); s.Tracked != 1 || s.Offboarded != 1 {
		t.Fatalf("restart forgot offboarding: %+v", s)
	}
	_ = m.HandleEvent(account("auth_success", "id-1", "", ""))
	_ = m.HandleEvent(account("auth_success", "id-1", "", ""))
	if cp.countType("offboarded_account_active") != 1 || !strings.Contains(cp.lastText(), `"ana"`) || !strings.Contains(cp.lastText(), "ana.lee") {
		t.Fatalf("alerts %d, text %q", cp.count(), cp.lastText())
	}
	_ = m.HandleEvent(account("user_updated", "id-1", "ana.lee", "account_enabled"))
	_ = m.HandleEvent(account("auth_success", "id-1", "ana.lee", ""))
	if cp.count() != 1 || m.LifecycleStatus().Offboarded != 0 {
		t.Fatal("an enabled account was still treated as offboarded")
	}
}

func TestLifecycleNameReuse(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(account("user_created", "id-1", "ana", ""))
	_ = m.HandleEvent(account("user_updated", "id-1", "ana", "account_deleted"))
	_ = m.HandleEvent(account("user_created", "id-2", "ANA", ""))
	if cp.countType("account_name_reused") != 1 || !strings.Contains(cp.lastText(), "id-1") || !strings.Contains(cp.lastText(), "deleted") {
		t.Fatalf("reuse not reported: %q", cp.lastText())
	}
	// The new holder keeps its own clean history.
	_ = m.HandleEvent(account("auth_success", "id-2", "ana", ""))
	_ = m.HandleEvent(account("auth_success", "", "ana", ""))
	if cp.count() != 1 {
		t.Fatalf("the new account inherited the old history: %q", cp.lastText())
	}
	// A name given up in a rename and then taken by someone else.
	_ = m.HandleEvent(account("user_created", "id-3", "cy", ""))
	_ = m.HandleEvent(account("user_updated", "id-3", "cy.ng", "renamed"))
	_ = m.HandleEvent(account("user_created", "id-4", "cy", ""))
	if cp.countType("account_name_reused") != 2 || !strings.Contains(cp.lastText(), "cy.ng") {
		t.Fatalf("reuse after a rename: %q", cp.lastText())
	}
	// Recreating the same offboarded ID is not an enable report.
	_ = m.HandleEvent(account("user_created", "id-1", "", ""))
	if cp.countType("offboarded_account_active") != 1 {
		t.Fatal("recreated account not reported")
	}
}

func TestLifecycleUnknownIdentityNeverJoins(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	conflict := account("user_updated", "id-1", "ana", "account_disabled")
	conflict.Details["subject_id"] = "id-2"
	typed := account("user_updated", "id-1", "ana", "account_disabled")
	typed.Details["subject_id"] = 7
	tenant := account("user_updated", "id-1", "ana", "account_disabled")
	tenant.Details["tenant_id"] = 7
	for _, e := range []*core.SecurityEvent{
		conflict, typed, tenant,
		account("user_updated", "", "ana", "account_disabled"),
		account("user_updated", "ANA", "ana", "account_disabled"), // the name again, not an ID
		account("user_updated", "unknown", "ana", "account_disabled"),
		account("user_updated", strings.Repeat("x", maxLifecycleLabel+1), "ana", "account_disabled"),
	} {
		_ = m.HandleEvent(e)
	}
	if s := m.LifecycleStatus(); s.Tracked != 0 || s.Unidentified != 7 {
		t.Fatalf("status %+v", s)
	}
	_ = m.HandleEvent(account("user_updated", "id-1", "ana", "offboarded"))
	_ = m.HandleEvent(account("auth_success", "", "ana", ""))
	if cp.countType("offboarded_name_active") != 1 || cp.countType("offboarded_account_active") != 0 || !strings.Contains(cp.lastText(), "not known") {
		t.Fatalf("a name-only report claimed too much: %q", cp.lastText())
	}
	// Another tenant and the response-eligible lane are separate histories.
	other := account("auth_success", "id-1", "ana", "")
	other.Details["tenant_id"] = "other"
	local := account("auth_success", "id-1", "ana", "")
	local.ObservationOnly = false
	_, _ = m.HandleEvent(other), m.HandleEvent(local)
	if cp.count() != 1 {
		t.Fatal("separate scopes were joined")
	}
}

func TestLifecycleReportOrder(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]interface{}{"enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Hour)
	at := func(e *core.SecurityEvent, offset time.Duration) *core.SecurityEvent {
		e.Details["event_time"] = t0.Add(offset).Format(time.RFC3339Nano)
		return e
	}
	_ = m.HandleEvent(at(account("user_updated", "id-1", "ana", "account_disabled"), 10*time.Minute))
	_ = m.HandleEvent(at(account("user_updated", "id-1", "ana", "account_enabled"), 5*time.Minute)) // late
	_ = m.HandleEvent(at(account("auth_success", "id-1", "ana", ""), 9*time.Minute))                // late
	if cp.count() != 0 || m.LifecycleStatus().Offboarded != 1 {
		t.Fatal("a late report changed the newer state")
	}
	_ = m.HandleEvent(at(account("auth_success", "id-1", "ana", ""), 11*time.Minute))
	if cp.countType("offboarded_account_active") != 1 {
		t.Fatal("use after offboarding missed")
	}
}

func TestLifecycleFloodCannotEraseOffboarding(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]interface{}{"enabled": true, "max_accounts": 20})
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(account("user_updated", "gone", "gone", "account_disabled")) // name equals ID: unknown
	_ = m.HandleEvent(account("user_updated", "gone-id", "gone", "account_disabled"))
	for i := 0; i < 500; i++ {
		_ = m.HandleEvent(account("auth_success", fmt.Sprint("id-", i), fmt.Sprint("user", i), ""))
	}
	if s := m.LifecycleStatus(); s.Tracked > 20 || s.Offboarded != 1 || s.Evicted == 0 || len(m.lifecycle.names) > 20 {
		t.Fatalf("status %+v, names %d", s, len(m.lifecycle.names))
	}
	_ = m.HandleEvent(account("auth_success", "gone-id", "gone", ""))
	if cp.countType("offboarded_account_active") != 1 {
		t.Fatal("offboarding was evicted")
	}
	for i := 0; i < 50; i++ {
		_ = m.HandleEvent(account("user_updated", fmt.Sprint("off-", i), "", "account_disabled"))
	}
	if s := m.LifecycleStatus(); s.Tracked != 20 || s.Offboarded != 20 || s.Refused != 31 {
		t.Fatalf("status %+v", s)
	}
}

func TestLifecycleSettingsAndDamagedState(t *testing.T) {
	m, cp, err := startLifecycle(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.HandleEvent(account("user_updated", "id-1", "ana", "account_disabled"))
	_ = m.HandleEvent(account("auth_success", "id-1", "ana", ""))
	if cp.count() != 0 || m.LifecycleStatus() != (LifecycleStatus{}) {
		t.Fatal("lifecycle ran without being enabled")
	}

	path := filepath.Join(t.TempDir(), "accounts.json")
	enabled := map[string]interface{}{"enabled": true, "state_file": path}
	for _, content := range []string{"", "{", `{"version":2}`, `{"version":1,"accounts":[null]}`, `{"version":1,"accounts":[{"scope":"s","id":"","status":"active"}]}`,
		`{"version":1,"accounts":[{"scope":"s","id":"a","status":"fine"}]}`, `{"version":1,"accounts":[{"scope":"s","id":"a","status":"active"},{"scope":"s","id":"a","status":"active"}]}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		m, cp, err := startLifecycle(t, enabled)
		if err != nil {
			t.Fatalf("damaged state %q stopped the engine: %v", content, err)
		}
		_ = m.HandleEvent(account("user_updated", "id-1", "ana", "account_disabled"))
		_ = m.HandleEvent(account("auth_success", "id-1", "ana", ""))
		m.lifecycle.save(true)
		if m.LifecycleStatus().StateError == "" || cp.countType("account_lifecycle_state") != 1 || cp.countType("offboarded_account_active") != 1 {
			t.Errorf("damaged state %q: %+v", content, m.LifecycleStatus())
		}
		if after, _ := os.ReadFile(path); string(after) != content {
			t.Errorf("damaged state %q was overwritten", content)
		}
	}
	for _, block := range []any{true, map[string]interface{}{}, map[string]interface{}{"enabled": 1}, map[string]interface{}{"enabled": true, "state_file": ""},
		map[string]interface{}{"enabled": true, "state_file": t.TempDir()}, map[string]interface{}{"enabled": true, "max_accounts": maxLifecycleAccounts + 1}} {
		if _, _, err := startLifecycle(t, block); err == nil {
			t.Errorf("accepted %v", block)
		}
	}
}

func TestFullLifecycleReportsAndFreesOldDeletions(t *testing.T) {
	m, cp, err := startLifecycle(t, map[string]interface{}{"enabled": true, "max_accounts": 10})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		_ = m.HandleEvent(account("user_updated", fmt.Sprint("off-", i), "", "account_disabled"))
	}
	for i := range 5 {
		_ = m.HandleEvent(account("user_updated", fmt.Sprint("new-", i), "", "account_disabled"))
	}
	if cp.countType("account_lifecycle_full") != 1 || m.LifecycleStatus().Refused != 5 {
		t.Fatalf("%d alerts, %+v", cp.countType("account_lifecycle_full"), m.LifecycleStatus())
	}
	m.lifecycle.mu.Lock()
	for _, a := range m.lifecycle.accounts {
		a.Status = accountDeleted
		a.StatusAt, a.LastSeen = a.StatusAt.Add(-2*lifecycleKeepDeleted), a.LastSeen.Add(-2*lifecycleKeepDeleted)
	}
	m.lifecycle.fullUntil = time.Time{}
	m.lifecycle.mu.Unlock()
	_ = m.HandleEvent(account("user_updated", "leaver", "", "account_disabled"))
	_ = m.HandleEvent(account("auth_success", "leaver", "", ""))
	if cp.countType("offboarded_account_active") != 1 {
		t.Fatal("a new leaver is not tracked after old deletions expired")
	}
}
