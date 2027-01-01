package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// attackChain makes an incident the way the engine does.
func attackChain(t *testing.T, s *Server) core.Incident {
	t.Helper()
	e := s.engine
	e.Config.Bus.DataDir = t.TempDir()
	e.Incidents = core.OpenIncidents(e.Config, e.Pipeline)
	e.Pipeline.AddHandler(func(a *core.Alert) { e.Incidents.Take(a) })
	chainFrom(t, s, "203.0.113.7")
	list := e.Incidents.List("")
	if len(list) != 1 {
		t.Fatal(len(list), "incidents")
	}
	return list[0]
}

func chainFrom(t *testing.T, s *Server, ip string) {
	t.Helper()
	e := s.engine
	correlator := core.NewThreatCorrelator(e.Logger, e.Pipeline, nil)
	for _, module := range []string{"auth_fortress", "network_guardian"} {
		event := core.NewSecurityEvent(module, "found", core.SeverityHigh, "x")
		event.SourceIP = ip
		alert := core.NewAlert(event, "found by "+module, "")
		e.Pipeline.Process(alert)
		correlator.Ingest(alert)
	}
}

func TestIncidentsAPI(t *testing.T) {
	s := operatorServer(t)
	s.engine.Config.Server.ReadOnlyKeys = []string{"reader"}
	id := attackChain(t, s).ID
	one := incidentsPath + "/" + id
	for _, c := range []struct {
		method, path, key, body string
		code                    int
		want                    string
	}{
		{"GET", incidentsPath, "reader", "", 200, `"alert_count":3`},
		{"GET", incidentsPath + "?state=open&limit=1", "reader", "", 200, `"total":1`},
		{"GET", incidentsPath + "?state=closed", "reader", "", 200, `"incidents":[]`},
		{"GET", incidentsPath + "?state=lost", "reader", "", 400, "state must be"},
		{"GET", incidentsPath + "?limit=0", "reader", "", 400, "limit must be"},
		{"POST", incidentsPath, "test-key", "", 405, ""},
		{"GET", one, "reader", "", 200, `"link":"part of a chain","status":"OPEN"`},
		{"GET", incidentsPath + "/inc-000000000000", "reader", "", 404, "no incident"},
		{"GET", one + "/close", "reader", "", 405, ""},
		{"GET", one + "/other", "reader", "", 404, ""},
		{"GET", one, "", "", 401, ""},
		{"POST", one + "/close", "reader", "", 403, ""},
		{"POST", one + "/close", "test-key", `{"notes":"x"}`, 400, "unknown field"},
		{"POST", one + "/close", "test-key", `{"note":"` + strings.Repeat("x", 301) + `"}`, 400, "300"},
		{"POST", one + "/reopen", "test-key", "", 409, "already"},
		{"POST", one + "/close", "test-key", `{"note":"our own test"}`, 200, `"by":"shared write key","note":"our own test"`},
		{"POST", one + "/close", "test-key", "", 409, "already"},
		{"POST", one + "/reopen", operatorKey(t, s, "alice", "analyst"), "", 200, `"by":"alice"`},
		{"POST", one + "/close", operatorKey(t, s, "bob", "viewer"), "", 403, ""},
		{"POST", one + "/assign", "reader", `{"owner":"anna"}`, 403, ""},
		{"GET", one + "/assign", "reader", "", 405, ""},
		{"POST", one + "/assign", "test-key", "", 400, "needs an owner"},
		{"POST", one + "/reopen", "test-key", `{"owner":"anna"}`, 400, "only assign"},
		{"POST", one + "/assign", "test-key", `{"owner":"` + strings.Repeat("x", 129) + `"}`, 400, "128"},
		{"POST", one + "/assign", "test-key", `{"owner":"anna"}`, 200, `"owner":"anna"`},
		{"POST", one + "/assign", "test-key", `{"owner":""}`, 200, `"state":"given back"`},
		{"GET", "/api/v1/status", "reader", "", 200, `"incidents":{"enabled":true,"open":1,`},
	} {
		got := operatorRequest(s, c.method, c.path, c.key, c.body)
		text := strings.Join(strings.Fields(got.Body.String()), "")
		if got.Code != c.code || !strings.Contains(text, strings.Join(strings.Fields(c.want), "")) {
			t.Errorf("%s %s with %q: %d %s", c.method, c.path, c.key, got.Code, got.Body)
		}
	}
	var list struct {
		Incidents []map[string]any `json:"incidents"`
	}
	_ = json.Unmarshal(operatorRequest(s, "GET", incidentsPath, "reader", "").Body.Bytes(), &list)
	if _, long := list.Incidents[0]["alerts"]; long {
		t.Error("the list repeats all alerts")
	}
	// Nothing keeps the change, and the person must know it.
	s.engine.Config.Bus.DataDir = ""
	s.engine.Incidents = core.OpenIncidents(s.engine.Config, s.engine.Pipeline)
	chainFrom(t, s, "203.0.113.8")
	id = s.engine.Incidents.List("")[0].ID
	if got := operatorRequest(s, "POST", incidentsPath+"/"+id+"/close", "test-key", ""); got.Code != 200 || !strings.Contains(got.Body.String(), "can be lost: incidents end with the engine") {
		t.Error("closed without a warning:", got.Code, got.Body)
	}
	s.engine.Incidents = nil
	if got := operatorRequest(s, "GET", incidentsPath, "reader", ""); got.Code != 503 || !strings.Contains(got.Body.String(), "switched off") {
		t.Error(got.Code, got.Body)
	}
	if got := operatorRequest(s, "GET", "/api/v1/status", "reader", ""); got.Code != 200 {
		t.Error("status without incidents:", got.Code)
	}
}
