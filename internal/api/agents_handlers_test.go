package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
	"github.com/rs/zerolog"
)

func TestAgentRoutes(t *testing.T) {
	engine := testEngine()
	engine.Config.Bus.DataDir = t.TempDir()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, engine.Logger)
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	engine.Bus = bus
	module := aicontainment.New()
	if err := engine.Registry.Register(module); err != nil {
		t.Fatal(err)
	}
	if err := module.Start(context.Background(), nil, core.NewAlertPipeline(zerolog.Nop(), 10), engine.Config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	handler := newTestServer(engine).server.Handler
	send := func(method, path, body string, key bool) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if key {
			authedReq(r)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	const call = `{"agent":"claude-code","session":"s1","via":"hook","tool":"Bash","arguments":{"command":"ls"}}`

	for _, path := range []string{"/api/v1/agents/call", "/api/v1/agents/pause", "/api/v1/agents/resume"} {
		if code, _ := send("POST", path, call, false); code != http.StatusUnauthorized {
			t.Errorf("%s without a key: %d", path, code)
		}
		if code, _ := send("GET", path, "", true); code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, code)
		}
		if code, _ := send("POST", path, "{", true); code != http.StatusBadRequest {
			t.Errorf("%s with a broken body: %d", path, code)
		}
		if permission, known := requiredPermission(path, "POST"); !known || permission == core.PermissionRead {
			t.Errorf("%s needs %q", path, permission)
		}
	}
	if code, body := send("POST", "/api/v1/agents/call", call, true); code != http.StatusOK || !strings.Contains(body, `"allow"`) {
		t.Error(code, body)
	}
	if code, body := send("POST", "/api/v1/agents/call", `{"agent":"a","via":"hook"}`, true); code != http.StatusBadRequest {
		t.Error(code, body)
	}
	if code, _ := send("POST", "/api/v1/agents/call", `{"agent":"`+strings.Repeat("a", 2<<20)+`"}`, true); code != http.StatusBadRequest {
		t.Error("a body over 1 MB:", code)
	}
	if code, body := send("POST", "/api/v1/agents/pause", `{"agent":"claude-code","minutes":5,"reason":"look"}`, true); code != http.StatusOK {
		t.Error(code, body)
	}
	if code, body := send("POST", "/api/v1/agents/pause", `{"agent":"claude-code","minutes":-5}`, true); code != http.StatusBadRequest {
		t.Error(code, body)
	}
	if code, body := send("POST", "/api/v1/agents/call", call, true); code != http.StatusOK || !strings.Contains(body, `"refuse"`) || !strings.Contains(body, `"paused"`) {
		t.Error(code, body)
	}
	code, body := send("GET", "/api/v1/agents?agent=claude-code", "", true)
	var view aicontainment.AgentView
	if err := json.Unmarshal([]byte(body), &view); err != nil || code != http.StatusOK || len(view.Sessions) != 1 || view.Sessions[0].Calls != 2 || !view.Sessions[0].Paused || len(view.Sessions[0].Recent) != 2 {
		t.Error(code, body)
	}
	if code, _ := send("POST", "/api/v1/agents/resume", `{"agent":"claude-code"}`, true); code != http.StatusOK {
		t.Error(code)
	}
	if code, _ := send("POST", "/api/v1/agents/resume", `{"agent":"claude-code"}`, true); code != http.StatusNotFound {
		t.Error("nothing is paused any more:", code)
	}
	engine.Config.Sensors.RequireSensorIngest = true
	if code, _ := send("POST", "/api/v1/agents/call", call, true); code != http.StatusForbidden {
		t.Error("an engine that wants sensor keys:", code)
	}
}
