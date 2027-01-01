package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func exceptionServer(t *testing.T) (*Server, func(severity core.Severity) *core.Alert) {
	t.Helper()
	s := operatorServer(t)
	s.engine.Pipeline.UseExceptions(core.OpenAlertExceptions(t.TempDir()))
	return s, func(severity core.Severity) *core.Alert {
		event := core.NewSecurityEvent("auth_fortress", "brute_force", severity, "x")
		event.SourceIP = "198.51.100.7"
		event.Details["username"] = "backup"
		a := core.NewAlert(event, "Brute Force", "text")
		s.engine.Pipeline.Process(a)
		return a
	}
}

func TestAlertExceptionHTTP(t *testing.T) {
	s, raise := exceptionServer(t)
	analyst := operatorKey(t, s, "anna", "analyst")
	viewer := operatorKey(t, s, "viktor", "viewer")
	admin := operatorKey(t, s, "ada", "administrator")
	a := raise(core.SeverityHigh)

	w := operatorRequest(s, "GET", exceptionsPath+"?like="+a.ID, viewer, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"possible":true`) || !strings.Contains(w.Body.String(), `"outsider_can_choose":false`) {
		t.Fatal(w.Code, w.Body)
	}
	body := `{"alert_id":"` + a.ID + `","reason":"old job","author":"somebody else"}`
	if w := operatorRequest(s, "POST", exceptionsPath, viewer, body); w.Code != 403 {
		t.Fatal("a viewer may add one", w.Code)
	}
	if w := operatorRequest(s, "POST", exceptionsPath, "", body); w.Code != 401 {
		t.Fatal("added without a key", w.Code)
	}
	for _, bad := range []string{"", "[]", `{"alert_id":"` + a.ID + `","reason":"x y z","mach":["address"]}`, `{"alert_id":"` + a.ID + `"}`} {
		if w := operatorRequest(s, "POST", exceptionsPath, analyst, bad); w.Code != 400 {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
	if w := operatorRequest(s, "POST", exceptionsPath, analyst, `{"alert_id":"none","reason":"old job"}`); w.Code != 404 {
		t.Fatal(w.Code)
	}
	w = operatorRequest(s, "POST", exceptionsPath, analyst, body)
	var added core.AlertException
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &added) != nil || added.Author != "anna" || added.AuthorKind != "operator" {
		t.Fatal("the named operator is not the author", w.Code, w.Body)
	}
	if quiet := raise(core.SeverityHigh); quiet.ExceptedBy != added.ID {
		t.Fatal("not used")
	}
	w = operatorRequest(s, "GET", "/api/v1/status", viewer, "")
	if !strings.Contains(w.Body.String(), `"alerts_kept_quiet":1`) {
		t.Fatal("not in the status", w.Body)
	}

	// Critical alerts are the administrator's decision.
	c := raise(core.SeverityCritical)
	critical := `{"alert_id":"` + c.ID + `","reason":"pen test","include_critical":true,"match":["address"]}`
	if w := operatorRequest(s, "POST", exceptionsPath, analyst, critical); w.Code != 403 {
		t.Fatal("an analyst silenced critical alerts", w.Code, w.Body)
	}
	if w := operatorRequest(s, "POST", exceptionsPath, admin, critical); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}

	if w := operatorRequest(s, "DELETE", exceptionsPath+"/"+added.ID, viewer, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := operatorRequest(s, "DELETE", exceptionsPath+"/ex-none", analyst, ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := operatorRequest(s, "PUT", exceptionsPath+"/"+added.ID, admin, ""); w.Code != 403 && w.Code != 405 {
		t.Fatal(w.Code)
	}
	if w := operatorRequest(s, "DELETE", exceptionsPath+"/"+added.ID, analyst, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	w = operatorRequest(s, "GET", exceptionsPath, viewer, "")
	if !strings.Contains(w.Body.String(), `"ended_by":"anna"`) {
		t.Fatal("who removed it is not on record", w.Body)
	}
}

func TestAlertExceptionRiskIsExplained(t *testing.T) {
	s, _ := exceptionServer(t)
	key := operatorKey(t, s, "anna", "analyst")
	event := core.NewSecurityEvent("auth_fortress", "sudo", core.SeverityHigh, "x")
	event.Details["username"] = "deploy"
	a := core.NewAlert(event, "Root Shell", "text")
	s.engine.Pipeline.Process(a)
	w := operatorRequest(s, "POST", exceptionsPath, key, `{"alert_id":"`+a.ID+`","reason":"deploys"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "can type this name") {
		t.Fatal(w.Code, w.Body)
	}
	if w := operatorRequest(s, "POST", exceptionsPath, key, `{"alert_id":"`+a.ID+`","reason":"deploys","accept_risk":true}`); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestAlertExceptionIsAudited(t *testing.T) {
	s, raise := exceptionServer(t)
	key := operatorKey(t, s, "anna", "analyst")
	_, records, mu := apiAuditFixture(t, s, true, nil)
	a := raise(core.SeverityHigh)
	w := operatorRequest(s, "POST", exceptionsPath, key, `{"alert_id":"`+a.ID+`","reason":"secret-reason"}`)
	var added core.AlertException
	_ = json.Unmarshal(w.Body.Bytes(), &added)
	if w := operatorRequest(s, "DELETE", exceptionsPath+"/"+added.ID, key, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err := s.engine.Audit.ExportThrough(context.Background(), s.engine.Audit.Status().Records); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	data, _ := json.Marshal(*records)
	if n := strings.Count(string(data), exceptionsPath); n < 4 || !strings.Contains(string(data), "anna") {
		t.Fatalf("%d audit lines: %s", n, data)
	}
	if strings.Contains(string(data), added.ID) || strings.Contains(string(data), "secret-reason") {
		t.Fatal("raw values in the audit trail")
	}
}
