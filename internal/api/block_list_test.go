package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/injection"
)

func TestBlockListForOtherFirewalls(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir, cfg.Alerts.EnableConsole = t.TempDir(), false
	cfg.Server.APIKeys, cfg.Server.ReadOnlyKeys = []string{"test-key"}, []string{"firewall-key"}
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: true, Preset: "safe"}
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	state := `[{"ip":"203.0.113.9","expires":"` + later + `"},{"ip":"198.51.100.4","expires":"` + later + `"}]`
	if err := os.WriteFile(filepath.Join(cfg.Bus.DataDir, "response-blocks.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServer(engine)
	ask := func(method, path string, change func(*http.Request)) *httptest.ResponseRecorder {
		r, rec := httptest.NewRequest(method, path, nil), httptest.NewRecorder()
		change(r)
		server.server.Handler.ServeHTTP(rec, r)
		return rec
	}
	password := func(key string) func(*http.Request) {
		return func(r *http.Request) { r.SetBasicAuth("firewall", key) }
	}
	if rec := ask("GET", blockListPath, password("firewall-key")); rec.Code != http.StatusNotFound {
		t.Fatalf("the list is on without the setting: %d", rec.Code)
	}
	cfg.Enforcement.BlockList.Enabled = true
	if engine.ResponseEngine == nil {
		engine.ResponseEngine = core.NewResponseEngine(server.logger, nil, engine.Pipeline, cfg)
	}
	if rec := ask("GET", blockListPath, password("firewall-key")); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("before the blocks are known: %d %q", rec.Code, rec.Body)
	}
	engine.ResponseEngine.Start(t.Context())
	defer engine.ResponseEngine.Stop()

	rec := ask("GET", blockListPath, password("firewall-key"))
	if rec.Code != 200 || rec.Body.String() != "198.51.100.4\n203.0.113.9\n" || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
	if rec := ask("GET", blockListPath, func(r *http.Request) { r.Header.Set("X-API-Key", "firewall-key") }); rec.Code != 200 {
		t.Fatalf("with a header: %d", rec.Code)
	}
	if rec := ask("POST", "/api/v1/enforce/rollback/203.0.113.200", func(r *http.Request) { r.Header.Set("X-API-Key", "test-key") }); rec.Code != http.StatusNotFound {
		t.Fatalf("undo of an address that is not blocked: %d %s", rec.Code, rec.Body)
	}
	for name, got := range map[string]int{
		"no key":                    ask("GET", blockListPath, func(*http.Request) {}).Code,
		"wrong key":                 ask("GET", blockListPath, password("other")).Code,
		"empty key":                 ask("GET", blockListPath, password("")).Code,
		"undo with a read-only key": ask("POST", "/api/v1/enforce/rollback/203.0.113.9", func(r *http.Request) { r.Header.Set("X-API-Key", "firewall-key") }).Code,
		"password for another page": ask("GET", "/api/v1/alerts", password("test-key")).Code,
		"a change":                  ask("POST", blockListPath, password("test-key")).Code,
	} {
		if got < 400 || got == http.StatusNotFound || got >= 500 {
			t.Errorf("%s: %d", name, got)
		}
	}

	// The web door refuses the same addresses, where a firewall sees only a proxy.
	if err := engine.Registry.Register(injection.New()); err != nil {
		t.Fatal(err)
	}
	cfg.WebDoor = core.WebDoorConfig{Enabled: true, RefuseAddresses: []string{core.BlockedAddresses}, TimeLimitMS: 5000}
	door, err := newDoor(engine, server.logger, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	door.publish, door.dryRun = func(*core.SecurityEvent) error { return nil }, func() bool { return false }
	d := &doorTest{door: door}
	if blocked, other := d.post("203.0.113.9", "/", ""), d.post("203.0.113.10", "/", ""); blocked != 403 || other != 200 {
		t.Errorf("web door: blocked %d, other %d", blocked, other)
	}
	door.work.Wait()
}
