package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOperatorViewsReplaceStockDashboard(t *testing.T) {
	// Freeze the stock v0.6.5 reader routes; no arbitrary endpoints and no actions on reads.
	expected := map[string]string{"overview": "status", "alerts": "alerts?limit=100", "modules": "modules", "enforcement": "enforce/status", "policies": "enforce/policies", "history": "enforce/history?limit=100", "approvals": "enforce/approvals/pending", "approval-history": "enforce/approvals/history?limit=100", "approval-settings": "enforce/config", "correlations": "correlator", "holds": "access/holds", "threats": "threats", "metrics": "metrics", "rust": "rust", "archive": "archive/status", "audit": "audit/status", "escalation": "escalation/status", "webhooks": "enforce/webhooks/stats", "dead-letters": "enforce/webhooks/dead-letters", "vault": "token-vault/status", "config": "config", "logs": "logs?limit=100", "live": "live", "identity": "ui-access"}
	if len(operatorViews) != len(expected) {
		t.Fatalf("%d views", len(operatorViews))
	}
	for name, path := range expected {
		if s, ok := operatorViews[name]; !ok || s.path != path {
			t.Errorf("missing %s %s", name, path)
		}
	}
	var out bytes.Buffer
	read := func(ctx context.Context, path string) ([]byte, error) {
		if path != "/api/v1/alerts?limit=100" {
			t.Fatalf("unexpected path: %s", path)
		}
		return []byte(`{"alerts":[{"id":"1","title":"Hello\u001b[2J","severity":"critical"},{"id":"2","title":"Something else"}]}`), nil
	}
	if err := watchOperatorView(context.Background(), &out, read, monitorOptions{once: true}, "alerts", "hello", false, false); err != nil || !strings.Contains(out.String(), "Hello") || strings.Contains(out.String(), "Something") || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("filter: %s %v", out.String(), err)
	}
	out.Reset()
	if err := watchOperatorView(context.Background(), &out, read, monitorOptions{once: true}, "../../shutdown", "", true, false); err == nil {
		t.Fatal("accepted arbitrary route")
	}
}
func TestOperatorChangesRequireBoundLocalExplicitCommand(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "POST" || r.URL.Path != "/api/v1/access/holds" || r.Header.Get("Authorization") != "Bearer test-only" {
			t.Fatal("wire contract")
		}
		var p map[string]string
		if json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 3 || p["operation"] != "pause" || p["name"] != "worker" || p["revision"] != "r1" {
			t.Fatal("bad payload")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"state":"paused"}`))
	}))
	defer srv.Close()
	o := dashboardActionOptions{action: "pause-hold", target: "worker", revision: "r1"}
	for _, x := range []struct {
		base, key string
		opt       dashboardActionOptions
	}{{srv.URL, "test-only", o}, {"https://example.invalid", "test-only", dashboardActionOptions{action: "reload-config", confirmed: true}}, {srv.URL, "", dashboardActionOptions{action: "reload-config", confirmed: true}}, {srv.URL, "test-only", dashboardActionOptions{action: "pause-hold", target: "worker", confirmed: true}}, {srv.URL, "test-only", dashboardActionOptions{action: "invalid", confirmed: true}}} {
		if err := runDashboardAction(context.Background(), &bytes.Buffer{}, x.base, x.key, x.opt); err == nil {
			t.Fatal("bad action accepted")
		}
	}
	if requests != 0 {
		t.Fatal("invalid action sent a request")
	}
	o.confirmed = true
	if err := runDashboardAction(context.Background(), &bytes.Buffer{}, srv.URL, "test-only", o); err != nil || requests != 1 {
		t.Fatalf("send: %d %v", requests, err)
	}
	for _, op := range []string{"approve", "reject"} {
		path, err := approvalDecisionPath(op, "sample-123")
		if err != nil || path != "/api/v1/enforce/"+op+"/sample-123" {
			t.Fatalf("bad approval route %q", path)
		}
		if _, err = approvalDecisionPath(op, "../oops"); err == nil {
			t.Fatal("invalid approval ID")
		}
	}
}
func TestOperatorForegroundNotice(t *testing.T) {
	seen := &operatorNotice{}
	check := func(raw string, newAlert, gap, valid bool) {
		t.Helper()
		n, g, v := seen.poll([]byte(raw))
		if n != newAlert || g != gap || v != valid {
			t.Fatalf("got %v/%v/%v expected %v/%v/%v", n, g, v, newAlert, gap, valid)
		}
	}
	check(`{"total":1,"alerts":[{"id":"old","severity":"HIGH"}]}`, false, false, true)
	check(`{"total":2,"alerts":[{"id":"new","severity":"CRITICAL"},{"id":"new","severity":"CRITICAL"}]}`, false, false, false)
	check(`{"total":2,"alerts":[{"id":"new","severity":"low"}]}`, false, false, false)
	check(`{"total":2,"alerts":[{"id":"old","severity":"HIGH"},{"id":"new","severity":"CRITICAL"}]}`, true, false, true)
	check(`{"total":2,"alerts":[{"id":"old","severity":"HIGH"},{"id":"new","severity":"CRITICAL"}]}`, false, false, true)
	arr := make([]map[string]string, 100)
	for i := range arr {
		arr[i] = map[string]string{"id": fmt.Sprintf("z-%d", i), "severity": "HIGH"}
	}
	d, _ := json.Marshal(map[string]any{"total": 100, "alerts": arr})
	check(string(d), true, true, true)
}
func TestOperatorReadOriginPolicy(t *testing.T) {
	for _, v := range []struct {
		base  string
		allow bool
	}{{"https://private.example:1780", true}, {"http://127.0.0.1:1780", true}, {"http://[::1]:1780", true}, {"http://localhost:1780", true}, {"http://notlocal.invalid:1780", false}, {"http://localhost.invalid", false}, {"https://u:k@example.invalid", false}, {"https://example.invalid/path", false}, {"https://example.invalid?hidden", false}, {"ftp://localhost", false}} {
		if (safeDashboardBase(v.base) == nil) != v.allow {
			t.Fatalf("wrong engine URL policy for %s", v.base)
		}
	}
	hit := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit++
		if r.URL.Path == "/second" {
			t.Fatal("followed redirect")
		}
		http.Redirect(w, r, "/second", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, err := monitorViewReader(srv.URL, "fixture")(context.Background(), "/first"); err == nil || hit != 1 {
		t.Fatal("dashboard reader followed a redirect")
	}
	if _, err := monitorViewReader("http://notlocal.invalid:1780", "fixture")(context.Background(), "/first"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatal("private plaintext read was not stopped before network")
	}
}
func TestOperatorExposureReviewIsBoundAndExpiring(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	opts := dashboardActionOptions{action: "review-finding", target: strings.Repeat("a", 32), revision: strings.Repeat("b", 32), value: "snoozed", reason: "Waiting on vendor evidence", days: 7, confirmed: true}
	p, body, err := opts.plan(now)
	if err != nil || p != "/api/v1/exposure/decisions" || !strings.Contains(string(body), "expires_at") {
		t.Fatalf("%s %v", body, err)
	}
	opts.days = 0
	if _, _, err = opts.plan(now); err == nil {
		t.Fatal("accepted an unbounded snooze")
	}
	opts.days = 7
	opts.revision = ""
	if _, _, err = opts.plan(now); err == nil {
		t.Fatal("accepted unbound decision")
	}
}
