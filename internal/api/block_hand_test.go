package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestBlockByHandOverTheAPI(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir, cfg.Alerts.EnableConsole = t.TempDir(), false
	cfg.Server.APIKeys, cfg.Server.ReadOnlyKeys = []string{"test-key"}, []string{"read-key"}
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: true, Preset: "safe"} // no firewall is touched
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServer(engine)
	ask := func(method, path, key, body string) *httptest.ResponseRecorder {
		r, rec := httptest.NewRequest(method, path, strings.NewReader(body)), httptest.NewRecorder()
		if key != "" {
			r.Header.Set("X-API-Key", key)
		}
		server.server.Handler.ServeHTTP(rec, r)
		return rec
	}
	const good = `{"target":"203.0.113.0/24","duration":"1h"}`
	engine.ResponseEngine = nil
	if rec := ask("POST", blockPath, "test-key", good); rec.Code != http.StatusBadRequest {
		t.Fatalf("without enforcement: %d %s", rec.Code, rec.Body)
	}
	engine.ResponseEngine = core.NewResponseEngine(server.logger, nil, engine.Pipeline, cfg)
	engine.ResponseEngine.Start(t.Context())
	defer engine.ResponseEngine.Stop()
	if rec := ask("POST", blockPath, "test-key", good); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"dry_run":true`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no key":           ask("POST", blockPath, "", good),
		"read-only key":    ask("POST", blockPath, "read-key", good),
		"read":             ask("GET", blockPath, "test-key", ""),
		"no body":          ask("POST", blockPath, "test-key", ""),
		"too wide":         ask("POST", blockPath, "test-key", `{"target":"203.0.0.0/8"}`),
		"the asker itself": ask("POST", blockPath, "test-key", `{"target":"192.0.2.0/24"}`), // httptest asks from 192.0.2.1
		"undo of nothing":  ask("POST", "/api/v1/enforce/rollback/203.0.113.0/24", "test-key", ""),
	} {
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if permission, known := requiredPermission(blockPath, "POST"); !known || permission != core.PermissionApprovals {
		t.Errorf("permission %q", permission)
	}
	if !isMutatingPath(blockPath, "POST") || isMutatingPath(blockListPath, "GET") {
		t.Error("the wrong route needs a full key")
	}
}
