package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// startMemory starts a monitor; the caller stops it to make it save.
func startMemory(t *testing.T, block any) (*Monitor, *capPipeline, error) {
	t.Helper()
	cp := newCapPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"service_account_memory": block}}
	m := New()
	err := m.Start(t.Context(), nil, cp.pipeline, cfg)
	return m, cp, err
}

func worksAs(m *Monitor, account, action, ip string) {
	e := core.NewSecurityEvent("test", "service_account_activity", core.SeverityInfo, "report")
	e.Details["account_id"], e.Details["action"], e.Details["resource"], e.SourceIP = account, action, "invoices", ip
	_ = m.HandleEvent(e)
}

// older makes what was learned look n hours older.
func older(m *Monitor, hours int) {
	m.svcAcctMon.mu.Lock()
	defer m.svcAcctMon.mu.Unlock()
	for _, p := range m.svcAcctMon.accounts {
		p.BaselineStart = p.BaselineStart.Add(-time.Duration(hours) * time.Hour)
	}
}

func TestServiceAccountsAreKnownAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep", "accounts.json")
	on := map[string]any{"enabled": true, "state_file": path}
	m, cp, err := startMemory(t, on)
	if err != nil {
		t.Fatal(err)
	}
	worksAs(m, "svc-billing", "read", "192.0.2.1")
	older(m, 25)
	worksAs(m, "svc-billing", "read", "192.0.2.1")
	worksAs(m, "svc-billing", "export", "192.0.2.1")
	worksAs(m, "svc-new", "read", "192.0.2.9")
	if err := m.Stop(); err != nil || cp.countType("unusual_svc_activity") != 1 {
		t.Fatal(err, cp.countType("unusual_svc_activity"))
	}
	saved, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(saved), "svc-billing") {
		t.Fatalf("the file names an account: %v %s", err, saved)
	}

	m, cp, err = startMemory(t, on)
	if err != nil {
		t.Fatal(err)
	}
	if s := m.ServiceAccountMemoryStatus(); !s.Enabled || s.Accounts != 2 || s.Learning != 1 || s.StateError != "" {
		t.Errorf("status %+v", s)
	}
	worksAs(m, "svc-billing", "read", "192.0.2.1")
	worksAs(m, "svc-billing", "export", "192.0.2.1") // told today already
	worksAs(m, "svc-new", "write", "192.0.2.9")      // still in its first day
	if len(cp.alerts) != 0 {
		t.Errorf("ordinary work after a restart: %s", cp.lastText())
	}
	worksAs(m, "svc-billing", "delete", "192.0.2.1")
	worksAs(m, "svc-billing", "read", "198.51.100.7")
	if cp.countType("unusual_svc_activity") != 1 || cp.countType("svc_unusual_ip") != 1 {
		t.Errorf("new work after a restart: %d alerts, %s", len(cp.alerts), cp.lastText())
	}
	_ = m.Stop()
}

func TestServiceAccountFileThatIsNotOurs(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, path string)
		stays  bool // the file is kept for a look at it
	}{
		"an address was added": {func(t *testing.T, path string) {
			data, _ := os.ReadFile(path)
			changed := strings.Replace(string(data), `"192.0.2.1"`, `"192.0.2.1","198.51.100.7"`, 1)
			if changed == string(data) {
				t.Fatal("the address is not in the file")
			}
			put(t, path, changed)
		}, true},
		"cut off": {func(t *testing.T, path string) {
			data, _ := os.ReadFile(path)
			put(t, path, string(data[:len(data)/2]))
		}, true},
		"empty":               {func(t *testing.T, path string) { put(t, path, "") }, true},
		"without a seal":      {func(t *testing.T, path string) { put(t, path, `{"version":1,"accounts":{}}`) }, true},
		"another key":         {func(t *testing.T, path string) { put(t, path+".key", strings.Repeat("ab", 32)) }, true},
		"a damaged key":       {func(t *testing.T, path string) { put(t, path+".key", "x") }, true},
		"the key is gone":     {func(t *testing.T, path string) { _ = os.Remove(path + ".key") }, true},
		"the file is gone":    {func(t *testing.T, path string) { _ = os.Remove(path) }, false},
		"gone with a bad key": {func(t *testing.T, path string) { _ = os.Remove(path); put(t, path+".key", "") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "accounts.json")
			on := map[string]any{"enabled": true, "state_file": path}
			m, _, err := startMemory(t, on)
			if err != nil {
				t.Fatal(err)
			}
			worksAs(m, "svc-billing", "read", "192.0.2.1")
			older(m, 48)
			_ = m.Stop()
			c.change(t, path)
			before, _ := os.ReadFile(path)

			m, cp, err := startMemory(t, on)
			if err != nil {
				t.Fatal(err)
			}
			if cp.countType("service_account_memory_state") != 1 || len(m.svcAcctMon.memory.saved) != 0 {
				t.Errorf("%d alerts, %d accounts", cp.countType("service_account_memory_state"), len(m.svcAcctMon.memory.saved))
			}
			worksAs(m, "svc-billing", "read", "198.51.100.7")
			older(m, 48)
			worksAs(m, "svc-billing", "delete", "198.51.100.7")
			if cp.countType("unusual_svc_activity") != 1 {
				t.Error("the check does not go on without the file")
			}
			_ = m.Stop()
			after, _ := os.ReadFile(path)
			if (string(after) == string(before)) != c.stays {
				t.Errorf("the file was %q and is %q", before, after)
			}
			if (m.ServiceAccountMemoryStatus().StateError != "") != c.stays {
				t.Errorf("status %+v", m.ServiceAccountMemoryStatus())
			}
		})
	}
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceAccountMemoryHasBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	on := map[string]any{"enabled": true, "state_file": path, "max_accounts": 3, "keep_days": 30}
	m, cp, err := startMemory(t, on)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		worksAs(m, fmt.Sprint("svc-", i), "read", "192.0.2.1")
	}
	older(m, 48)
	for i := range 50 {
		worksAs(m, fmt.Sprint("made-up-", i), "read", "198.51.100.7")
	}
	worksAs(m, "svc-0", "delete", "192.0.2.1")
	if s := m.ServiceAccountMemoryStatus(); s.Accounts != 3 || s.Refused != 50 || cp.countType("unusual_svc_activity") != 1 {
		t.Errorf("a flood of names pushed a known account out: %+v", s)
	}
	_ = m.Stop()

	// Somebody lowered the limit: the accounts seen last stay.
	on["max_accounts"] = 2
	m, _, err = startMemory(t, on)
	if err != nil {
		t.Fatal(err)
	}
	if s := m.ServiceAccountMemoryStatus(); s.Accounts != 2 {
		t.Errorf("status %+v", s)
	}
	m.svcAcctMon.forget(time.Now().Add(8 * 24 * time.Hour)) // full, so a week is enough
	if s := m.ServiceAccountMemoryStatus(); s.Accounts != 0 {
		t.Errorf("old accounts stay: %+v", s)
	}
	_ = m.Stop()

	now := time.Now()
	sm := NewServiceAccountMonitor()
	sm.keep, sm.memory = 30*24*time.Hour, &serviceMemory{saved: map[string]*svcAccountProfile{}}
	at := func(hours int) int64 { return now.Add(time.Duration(hours) * time.Hour).Unix() }
	sm.restore(savedServiceFile{Saved: at(-40), Accounts: map[string]*savedServiceRecord{
		"old": {Since: at(-2000), Seen: at(-1000)}, "nothing": nil,
		"first day":   {Since: at(-45), Seen: at(-41)},
		"wrong clock": {Since: at(5000), Seen: at(5000), News: map[string][2]int64{"action x": {at(5000), at(5000)}}},
	}}, now)
	if len(sm.memory.saved) != 2 {
		t.Fatalf("restored %v", sm.memory.saved)
	}
	if p := sm.memory.saved["first day"]; now.Sub(p.BaselineStart).Round(time.Hour) != 5*time.Hour {
		t.Errorf("the time without the engine counts: %s", now.Sub(p.BaselineStart))
	}
	if p := sm.memory.saved["wrong clock"]; p.BaselineStart.After(now) || p.LastSeen.After(now) || p.news["action x"].told.After(now) {
		t.Errorf("a wrong clock keeps an account quiet: %+v", p)
	}
	long := strings.Repeat("a", 5000)
	if len(shortLabel(long)) > longestServiceLabel || shortLabel(long) == shortLabel(long+"b") {
		t.Error("long actions are kept whole or mixed up")
	}
}

func TestServiceAccountMemorySettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	for _, block := range []any{true, map[string]any{"enabled": "yes"}, map[string]any{"enabled": true}, map[string]any{"enabled": true, "state_file": " "},
		map[string]any{"enabled": true, "state_file": path, "max_accounts": 0}, map[string]any{"enabled": true, "state_file": path, "max_accounts": maxServiceAccounts + 1},
		map[string]any{"enabled": true, "state_file": path, "keep_days": 3}, map[string]any{"enabled": true, "state_file": path, "keep": 30},
		map[string]any{"enabled": true, "state_file": t.TempDir()}} {
		if _, _, err := startMemory(t, block); err == nil {
			t.Errorf("accepted %v", block)
		}
	}
	m, _, err := startMemory(t, map[string]any{"enabled": false, "state_file": path})
	if err != nil || m.ServiceAccountMemoryStatus().Enabled {
		t.Error("it is not off", err)
	}
	_ = m.Stop()
	if _, err := os.Stat(path); err == nil {
		t.Error("a file was written although it is off")
	}
}
