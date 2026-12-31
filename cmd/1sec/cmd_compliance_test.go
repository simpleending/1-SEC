package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/compliance"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

func TestComplianceReadsTheRunningEngine(t *testing.T) {
	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/modules":
			_, _ = io.WriteString(w, `{"modules":[{"name":"auth_fortress","enabled":true,"activity":{"state":"working","events_handled":7}}]}`)
		case "/api/v1/alerts":
			_, _ = io.WriteString(w, `{"alerts":[
				{"module":"auth_fortress","timestamp":"`+now.Add(-time.Hour).Format(time.RFC3339)+`"},
				{"module":"host_check","timestamp":"`+now.Add(-time.Hour).Format(time.RFC3339)+`","metadata":{"host_checks":["account-lockout"]}},
				{"module":"other","timestamp":"`+now.Format(time.RFC3339)+`","metadata":{"host_checks":["account-lockout"]}}]}`)
		}
	}))
	defer srv.Close()

	evidence, _ := engineEvidence(srv.URL, "k", time.Second)
	evidence.Host = []hostcheck.Result{{ID: "account-lockout", Status: hostcheck.Fail, Detail: "accounts never lock"}}
	pci, _ := compliance.ByKey("pci")
	report := compliance.Build(pci, evidence, now.AddDate(0, 0, -1), now)
	var out strings.Builder
	renderCompliance(&out, report)
	text := out.String()
	at := strings.Index(text, "8.3.4")
	part := text[at : at+strings.Index(text[at:], "\n\n")]
	for _, want := range []string{"auth_fortress (receiving data, 7 events)", "0 pass, 1 fail, 0 unknown", "accounts never lock", "Alerts:      2"} {
		if !strings.Contains(part, want) {
			t.Errorf("missing %q in %q", want, part)
		}
	}
	for _, want := range []string{"not proof of compliance", "Not covered by 1-SEC"} {
		if !strings.Contains(text, want) {
			t.Error("missing", want)
		}
	}

	// A wrong key, like a stopped engine, gives unknown and never zero.
	evidence, notes := engineEvidence(srv.URL, "wrong", time.Second)
	out.Reset()
	renderCompliance(&out, compliance.Build(pci, evidence, now.AddDate(0, 0, -1), now))
	if evidence.Modules != nil || evidence.Alerts != nil || len(notes) != 1 ||
		!strings.Contains(out.String(), "auth_fortress (unknown)") || strings.Contains(out.String(), "Alerts:      0") {
		t.Errorf("%v %s", notes, out.String())
	}
}

func TestHostCheckOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	results := []hostcheck.Result{
		{ID: "a", Status: hostcheck.Pass, Detail: "fine"},
		{ID: "b", Status: hostcheck.Fail, Detail: "off", Fix: "Turn b on."},
		{ID: "c", Status: hostcheck.Unknown, Detail: "needs rights"},
	}
	var out strings.Builder
	writeHostChecks(&out, FormatTable, "linux", false, results)
	for _, want := range []string{"PASS", "FAIL", "UNKNOWN", "Turn b on.", "1 pass, 1 fail, 1 unknown", "without administrator rights"} {
		if !strings.Contains(out.String(), want) {
			t.Error("missing", want, out.String())
		}
	}
	out.Reset()
	writeHostChecks(&out, FormatJSON, "linux", true, results)
	var reply struct {
		System  string             `json:"system"`
		Checks  []hostcheck.Result `json:"checks"`
		Summary hostcheck.Summary  `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out.String()), &reply); err != nil || reply.System != "linux" || len(reply.Checks) != 3 || reply.Summary != (hostcheck.Summary{Pass: 1, Fail: 1, Unknown: 1}) {
		t.Fatal(err, out.String())
	}
}
