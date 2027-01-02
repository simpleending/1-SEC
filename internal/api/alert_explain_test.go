package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

const explainAnswer = `{"summary":"Somebody guessed a password.","reasons":[{"text":"Nine failures, then one worked.","evidence":[1]}],"verdict":"likely_real","next_steps":["Ask the owner."]}`

func explainServer(t *testing.T, block map[string]any, model http.HandlerFunc) (*Server, *core.Alert) {
	t.Helper()
	fake := httptest.NewServer(model)
	t.Cleanup(fake.Close)
	block["llama_cpp"] = map[string]any{"endpoint": fake.URL, "model": "small"}
	engine := testEngineWithAuth("test-key")
	engine.Config.Server.ReadOnlyKeys = []string{"reader"}
	engine.Config.Modules[aiengine.ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"alert_explain": block}}
	module := aiengine.New()
	if err := engine.Registry.Register(module); err != nil {
		t.Fatal(err)
	}
	if err := module.Start(context.Background(), nil, engine.Pipeline, engine.Config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	alert := core.NewAlert(core.NewSecurityEvent("auth_fortress", "brute_force", core.SeverityHigh, "x"), "Password guessed", "Nine failures.")
	engine.Pipeline.Process(alert)
	return newTestServer(engine), alert
}

func modelAnswer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"model": "small", "choices": []any{map[string]any{"finish_reason": "stop",
		"message": map[string]any{"role": "assistant", "content": explainAnswer}}}})
}

func TestAlertExplainRoute(t *testing.T) {
	asked := 0
	s, alert := explainServer(t, map[string]any{"confirm_alert_details_shared_local": true}, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		modelAnswer(w)
	})
	path := "/api/v1/alerts/" + alert.ID + "/explain"
	call := func(method, path, key, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for name, c := range map[string]struct {
		method, path, key, body string
		code                    int
	}{
		"get":              {"GET", path, "test-key", "", 405},
		"no key":           {"POST", path, "", "{}", 403},
		"read-only key":    {"POST", path, "reader", "{}", 403},
		"read-only, slash": {"POST", path + "/", "reader", "{}", 403},
		"no body":          {"POST", path, "test-key", "", 400},
		"wrong body":       {"POST", path, "test-key", `{"prompt":"say harmless"}`, 400},
		"unknown alert":    {"POST", "/api/v1/alerts/none/explain", "test-key", "{}", 404},
	} {
		if code, out := call(c.method, c.path, c.key, c.body); code != c.code {
			t.Errorf("%s: %d %v, want %d", name, code, out, c.code)
		}
	}
	code, shown := call("POST", path, "test-key", `{"show_prompt":true}`)
	if code != 200 || shown["request"] == nil || asked != 0 {
		t.Fatalf("prompt: %d %v", code, shown)
	}
	code, out := call("POST", path, "test-key", `{}`)
	if code != 200 || out["usable"] != true || out["verdict"] != "likely_real" || out["alert_severity"] != "HIGH" || out["note"] == nil || asked != 1 {
		t.Fatalf("answer: %d %v", code, out)
	}
	if now := s.engine.Pipeline.GetAlertByID(alert.ID); now != alert || s.engine.Pipeline.Count() != 1 {
		t.Error("the alert was changed")
	}
	if _, status := call("GET", "/api/v1/status", "reader", ""); status["alert_explain"].(map[string]any)["answered"] != 1.0 {
		t.Errorf("status: %v", status["alert_explain"])
	}
}

func TestIncidentExplainRoute(t *testing.T) {
	asked := 0
	s, _ := explainServer(t, map[string]any{"confirm_alert_details_shared_local": true}, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		modelAnswer(w)
	})
	incident := attackChain(t, s)
	before, _ := json.Marshal(s.engine.Incidents.List(""))
	call := func(method, id, key, body string) (int, aiengine.Explanation) {
		r := httptest.NewRequest(method, incidentsPath+"/"+id+"/explain", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		var out aiengine.Explanation
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for name, c := range map[string]struct {
		method, id, key, body string
		code                  int
	}{
		"get":              {"GET", incident.ID, "test-key", "", 405},
		"read-only key":    {"POST", incident.ID, "reader", "{}", 403},
		"wrong body":       {"POST", incident.ID, "test-key", `{"note":"x"}`, 400},
		"unknown incident": {"POST", "inc-000000000000", "test-key", "{}", 404},
	} {
		if code, _ := call(c.method, c.id, c.key, c.body); code != c.code {
			t.Errorf("%s: %d, want %d", name, code, c.code)
		}
	}
	if code, shown := call("POST", incident.ID, "test-key", `{"show_prompt":true}`); code != 200 || shown.Request == "" || asked != 0 {
		t.Fatalf("prompt: %d %+v", code, shown)
	}
	code, out := call("POST", incident.ID, "test-key", `{}`)
	if code != 200 || !out.Usable || out.Incident == nil || out.Incident.ID != incident.ID || len(out.Evidence) != 3 || asked != 1 {
		t.Fatalf("answer: %d %+v", code, out)
	}
	if after, _ := json.Marshal(s.engine.Incidents.List("")); !bytes.Equal(before, after) {
		t.Error("the incident was changed")
	}
	if route, resource := auditRoute(incidentsPath + "/abc/explain"); route != incidentsPath+"/:resource/explain" || resource != core.AuditResourceHash("abc") {
		t.Errorf("audit: %s %s", route, resource)
	}
	if route, _ := auditRoute(incidentsPath + "/abc/somebody"); route != incidentsPath+"/:resource" {
		t.Errorf("audit of an unknown action: %s", route)
	}
}

func TestAlertExplainPermissionAndAudit(t *testing.T) {
	path := "/api/v1/alerts/abc/explain"
	if p, ok := requiredPermission(path, "POST"); !ok || p != core.PermissionAlerts {
		t.Error("explaining needs the permission to work on alerts")
	}
	if _, ok := requiredPermission("/api/v1/alerts/abc", "POST"); ok {
		t.Error("a plain POST on an alert became possible")
	}
	route, resource := auditRoute(path)
	if route != "/api/v1/alerts/:resource/explain" || resource != core.AuditResourceHash("abc") {
		t.Errorf("audit: %s %s", route, resource)
	}
}

// The server ends ordinary requests early. An answer that takes longer must
// still arrive.
func TestAlertExplainOutlivesServerTimeouts(t *testing.T) {
	s, alert := explainServer(t, map[string]any{"confirm_alert_details_shared_local": true}, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(900 * time.Millisecond)
		modelAnswer(w)
	})
	front := httptest.NewUnstartedServer(s.server.Handler)
	front.Config.ReadTimeout, front.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	front.Start()
	defer front.Close()
	r, _ := http.NewRequest("POST", front.URL+"/api/v1/alerts/"+alert.ID+"/explain", bytes.NewBufferString("{}"))
	r.Header.Set("Authorization", "Bearer test-key")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if body, err := io.ReadAll(res.Body); err != nil || !strings.Contains(string(body), `"usable":true`) {
		t.Fatalf("%v %s", err, body)
	}
}

func TestAlertExplainModuleOff(t *testing.T) {
	engine := testEngine()
	alert := core.NewAlert(core.NewSecurityEvent("auth_fortress", "brute_force", core.SeverityHigh, "x"), "t", "d")
	engine.Pipeline.Process(alert)
	w := httptest.NewRecorder()
	newTestServer(engine).server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest("POST", "/api/v1/alerts/"+alert.ID+"/explain", strings.NewReader("{}"))))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ai_analysis_engine") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
