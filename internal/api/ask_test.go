package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAskRoute(t *testing.T) {
	asked := 0
	s, _ := explainServer(t, map[string]any{"confirm_alert_details_shared_local": true}, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "small", "choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"role": "assistant",
			"content": `{"look_in":"alerts","since":"7d","until":"","ip":"192.0.2.7","user":"","module":"","type":"","min_severity":"HIGH","text":""}`}}}})
	})
	call := func(method, key, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, askPath, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	const question = `{"question":"serious alerts about 192.0.2.7 this week"}`
	for name, c := range map[string]struct {
		method, key, body string
		code              int
	}{
		"get": {"GET", "test-key", "", 405}, "no key": {"POST", "", question, 403}, "read-only key": {"POST", "reader", question, 403},
		"no body": {"POST", "test-key", "", 400}, "other field": {"POST", "test-key", `{"question":"abc","run":true}`, 400},
		"too long": {"POST", "test-key", `{"question":"` + strings.Repeat("a", 9000) + `"}`, 400},
	} {
		if code, out := call(c.method, c.key, c.body); code != c.code || asked != 0 {
			t.Errorf("%s: %d %v, want %d", name, code, out, c.code)
		}
	}
	code, out := call("POST", "test-key", question)
	filters, _ := out["filters"].(map[string]any)
	if code != 200 || out["usable"] != true || out["look_in"] != "alerts" || filters["ip"] != "192.0.2.7" || filters["min_severity"] != "HIGH" || filters["since"] == nil || asked != 1 {
		t.Fatalf("%d %v", code, out)
	}
	if p, ok := requiredPermission(askPath, "POST"); !ok || p != core.PermissionAlerts {
		t.Error("the filter is for a search, which needs the permission to work on alerts")
	}
}

func TestAskModuleOff(t *testing.T) {
	w := httptest.NewRecorder()
	newTestServer(testEngine()).server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest("POST", askPath, strings.NewReader(`{"question":"abc"}`))))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ai_analysis_engine") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
