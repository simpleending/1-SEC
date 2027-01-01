package ransomware

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type canaryAlerts struct {
	mu     sync.Mutex
	alerts []*core.Alert
}

func (c *canaryAlerts) all() []*core.Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*core.Alert(nil), c.alerts...)
}

func startCanaryModule(t *testing.T, settings map[string]interface{}) (*Interceptor, *canaryAlerts) {
	t.Helper()
	got := &canaryAlerts{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) {
		got.mu.Lock()
		defer got.mu.Unlock()
		got.alerts = append(got.alerts, a)
	})
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	module := New()
	if err := module.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	if m := module.canaries; m != nil {
		m.mu.Lock()
		m.hold = 0 // tests look by themselves
		m.mu.Unlock()
	}
	return module, got
}

func canarySettings(t *testing.T, dirs ...string) map[string]interface{} {
	t.Helper()
	list := make([]interface{}, len(dirs))
	for n, dir := range dirs {
		list[n] = dir
	}
	return map[string]interface{}{
		"canary_dirs":          list,
		"canary_state_file":    filepath.Join(t.TempDir(), "state.json"),
		"canary_check_seconds": 3600, // tests scan directly
	}
}

func TestCanariesDeployWithoutTouchingExistingFiles(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "report.csv")
	if err := os.WriteFile(mine, []byte("user data"), 0o600); err != nil {
		t.Fatal(err)
	}
	module, got := startCanaryModule(t, canarySettings(t, dir))
	status := module.CanaryStatus()
	if status.Deployed != 2 || len(got.all()) != 0 {
		t.Fatalf("status = %+v", status)
	}
	module.canaries.scan()
	if data, _ := os.ReadFile(mine); string(data) != "user data" || len(got.all()) != 0 {
		t.Fatal("untouched canaries must stay quiet and user files unchanged")
	}
}

func TestCanaryTamperingRaisesOneCriticalAlert(t *testing.T) {
	tamper := map[string]struct {
		do   func(path string) error
		want string
	}{
		"encrypted in place": {func(p string) error {
			data, _ := os.ReadFile(p)
			for i := range data {
				data[i] ^= 0x5a
			}
			return os.WriteFile(p, data, 0o600)
		}, "was modified"},
		"appended": {func(p string) error { return os.WriteFile(p, []byte("x"), 0o600) }, "was modified"},
		"renamed":  {func(p string) error { return os.Rename(p, p+".locked") }, "deleted or renamed"},
		"deleted":  {os.Remove, "deleted or renamed"},
	}
	for name, tc := range tamper {
		t.Run(name, func(t *testing.T) {
			module, got := startCanaryModule(t, canarySettings(t, t.TempDir()))
			victim := module.CanaryStatus().Paths[0]
			if err := tc.do(victim); err != nil {
				t.Fatal(err)
			}
			module.canaries.scan()
			module.canaries.scan() // the same change is reported once
			// The system can tell of the change first, and that alert comes by itself.
			for end := time.Now().Add(10 * time.Second); len(got.all()) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			}
			alerts := got.all()
			if len(alerts) != 1 {
				t.Fatalf("alerts = %d", len(alerts))
			}
			a := alerts[0]
			if a.Severity != core.SeverityCritical || a.Type != "canary_triggered" || !strings.Contains(a.Description, tc.want) || !strings.Contains(a.Description, victim) {
				t.Fatalf("alert = %s %s %q", a.Severity, a.Type, a.Description)
			}
			status := module.CanaryStatus()
			if status.Deployed != 2 || status.Triggered != 1 || status.Paths[0] == victim && status.Paths[1] == victim {
				t.Fatalf("canary was not replaced: %+v", status)
			}
		})
	}
}

func TestCanaryReplacementIsBounded(t *testing.T) {
	dir := t.TempDir()
	module, got := startCanaryModule(t, canarySettings(t, dir))
	for n := 0; n < maxCanaryRedeploys+5; n++ {
		for _, path := range module.CanaryStatus().Paths {
			_ = os.WriteFile(path, []byte("x"), 0o600)
		}
		module.canaries.scan()
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) > 2+maxCanaryRedeploys || len(got.all()) > 2+maxCanaryRedeploys {
		t.Fatalf("files = %d alerts = %d", len(entries), len(got.all()))
	}
}

func TestCanaryTamperingWhileStoppedIsReported(t *testing.T) {
	settings := canarySettings(t, t.TempDir())
	first, _ := startCanaryModule(t, settings)
	paths := first.CanaryStatus().Paths
	_ = first.Stop()
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}
	second, got := startCanaryModule(t, settings)
	alerts := got.all()
	if len(alerts) != 1 || !strings.Contains(alerts[0].Description, "while monitoring was stopped") {
		t.Fatalf("alerts = %d", len(alerts))
	}
	status := second.CanaryStatus()
	if status.Deployed != 2 || status.Paths[0] != paths[1] {
		t.Fatalf("intact canary should be kept and the lost one replaced: %+v", status)
	}
}

func TestCanariesAreRemovedWhenNoLongerConfigured(t *testing.T) {
	dir := t.TempDir()
	settings := canarySettings(t, dir)
	first, _ := startCanaryModule(t, settings)
	touched := first.CanaryStatus().Paths[0]
	_ = first.Stop()
	_ = os.WriteFile(touched, []byte("evidence"), 0o600)

	settings["canary_dirs"] = []interface{}{}
	second, got := startCanaryModule(t, settings)
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || filepath.Join(dir, entries[0].Name()) != touched {
		t.Fatalf("only the altered file should remain, found %d", len(entries))
	}
	if second.CanaryStatus().Deployed != 0 || len(got.all()) != 0 {
		t.Fatal("retired canaries should not be watched")
	}
}

func TestCanaryWatcherRunsOnItsInterval(t *testing.T) {
	settings := canarySettings(t, t.TempDir())
	settings["canary_check_seconds"] = 1
	module, got := startCanaryModule(t, settings)
	if err := os.Remove(module.CanaryStatus().Paths[0]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); len(got.all()) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no alert from the background watcher")
		}
	}
}

func TestCanaryBadConfigurationStopsStart(t *testing.T) {
	damaged := filepath.Join(t.TempDir(), "state.json")
	_ = os.WriteFile(damaged, []byte("{"), 0o600)
	bad := map[string]map[string]interface{}{
		"relative":       {"canary_dirs": []interface{}{"docs"}},
		"missing":        {"canary_dirs": []interface{}{filepath.Join(t.TempDir(), "none")}},
		"not a list":     {"canary_dirs": "/tmp"},
		"bad interval":   {"canary_dirs": []interface{}{t.TempDir()}, "canary_check_seconds": 0, "canary_state_file": filepath.Join(t.TempDir(), "s.json")},
		"damaged record": {"canary_state_file": damaged},
	}
	for name, settings := range bad {
		t.Run(name, func(t *testing.T) {
			cfg := core.DefaultConfig()
			cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
			module := New()
			defer module.Stop()
			if err := module.Start(context.Background(), nil, nil, cfg); err == nil {
				t.Fatal("started with canary settings it cannot honour")
			}
		})
	}
}
