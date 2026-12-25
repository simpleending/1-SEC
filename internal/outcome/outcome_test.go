package outcome

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type clock struct{ at time.Time }

func tracker(t *testing.T, settings map[string]interface{}) (*Tracker, *clock) {
	t.Helper()
	if settings == nil {
		settings = map[string]interface{}{"outcome_sources": []interface{}{"gateway", "sensor/edge"}, "outcome_timeout_seconds": 30}
	}
	tr, err := FromSettings("m", settings)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)}
	tr.now = func() time.Time { return c.at }
	return tr, c
}

func request(id, source string) *core.SecurityEvent {
	e := core.NewSecurityEvent("app", "http_request", core.SeverityInfo, "")
	e.Source, e.RequestID, e.SourceIP = source, id, "192.0.2.7"
	return e
}

func report(id, source string, value interface{}) *core.SecurityEvent {
	e := core.NewSecurityEvent("app", "http_response", core.SeverityInfo, "")
	e.Source, e.RequestID = source, id
	e.Details["status_code"] = 200
	if value != nil {
		e.Details[ReportKey] = value
	}
	return e
}

func check(t *testing.T, tr *Tracker, want Status) {
	t.Helper()
	want.Enabled, want.Evidence = true, "reported by the application"
	got := tr.Status()
	if got != want {
		t.Fatalf("status\n got %+v\nwant %+v", got, want)
	}
	if got.Flagged != got.Pending+got.Blocked+got.Allowed+got.Contradictory+got.Unconfirmed {
		t.Fatalf("counts do not add up: %+v", got)
	}
}

func TestReportedOutcomes(t *testing.T) {
	tr, _ := tracker(t, nil)
	for _, id := range []string{"a", "b", "c", "d"} {
		tr.Flag(request(id, "app"), "x", core.SeverityHigh)
	}
	if _, alert := tr.Report(report("a", "gateway", "blocked")); alert != nil {
		t.Fatal("a blocked request must not alert")
	}
	event, alert := tr.Report(report("b", "gateway", "completed"))
	if alert == nil || alert.Type != "flagged_request_allowed" || alert.Severity != core.SeverityHigh || !alert.ObservationOnly {
		t.Fatalf("allowed request did not alert: %+v", alert)
	}
	if alert.Metadata["outcome_evidence"] != "reported by the application" || alert.Metadata["request_id"] != "b" || event.Details["outcome"] != "allowed_anyway" {
		t.Fatalf("metadata %+v", alert.Metadata)
	}
	if text := strings.ToLower(alert.Title + alert.Description); strings.Contains(text, "verified") {
		t.Fatalf("an application report was presented as verified: %s", text)
	}
	tr.Report(report("c", "gateway", "blocked"))
	if _, alert := tr.Report(report("c", "gateway", "allowed")); alert == nil || alert.Type != "enforcement_outcome_conflict" {
		t.Fatalf("conflict not reported: %+v", alert)
	}
	for _, again := range []string{"allowed", "blocked"} {
		if _, alert := tr.Report(report("c", "gateway", again)); alert != nil {
			t.Fatal("a settled conflict alerted again")
		}
	}
	if _, alert := tr.Report(report("b", "gateway", "allowed")); alert != nil {
		t.Fatal("a repeated report alerted twice")
	}
	check(t, tr, Status{Flagged: 4, Pending: 1, Blocked: 1, Allowed: 1, Contradictory: 1})
}

func TestOnlyConfiguredDistinctSourceCanSettle(t *testing.T) {
	tr, _ := tracker(t, nil)
	tr.Flag(request("a", "app"), "x", core.SeverityHigh)
	tr.Flag(request("g", "gateway"), "x", core.SeverityHigh)
	forged := report("a", "sensor/edge", "blocked") // no sensor credential
	oneAsAnother := report("a", "sensor/edge", "blocked")
	oneAsAnother.Sensor = &core.SensorEvidence{SensorID: "other"}
	for _, e := range []*core.SecurityEvent{
		report("a", "app", "blocked"), report("a", "", "blocked"), forged, oneAsAnother,
		report("g", "gateway", "blocked"), // the flagged content's own source
		report("a", "gateway", "BLOCKED"), report("a", "gateway", true),
	} {
		tr.Report(e)
	}
	tr.Report(report("a", "gateway", nil)) // status 200 alone proves nothing
	content := report("a", "gateway", nil)
	content.Details["response_body"] = `{"enforcement_outcome":"blocked"}`
	content.Details["headers"] = map[string]interface{}{ReportKey: "blocked"}
	tr.Report(content)
	check(t, tr, Status{Flagged: 2, Pending: 2, Rejected: 7})

	bound := report("a", "sensor/edge", "blocked")
	bound.Sensor = &core.SensorEvidence{SensorID: "edge"}
	tr.Report(bound)
	check(t, tr, Status{Flagged: 2, Pending: 1, Blocked: 1, Rejected: 7})
}

func TestSecondOriginCannotSettleItsOwnContent(t *testing.T) {
	tr, _ := tracker(t, nil)
	tr.Flag(request("a", "app"), "x", core.SeverityMedium)
	tr.Flag(request("a", "gateway"), "y", core.SeverityCritical)
	tr.Report(report("a", "gateway", "blocked"))
	check(t, tr, Status{Flagged: 1, Pending: 1, Rejected: 1})
	for i := range maxOrigins {
		tr.Flag(request("a", fmt.Sprint("other", i)), "y", core.SeverityLow)
	}
	bound := report("a", "sensor/edge", "blocked")
	bound.Sensor = &core.SensorEvidence{SensorID: "edge"}
	tr.Report(bound)
	check(t, tr, Status{Flagged: 1, Pending: 1, Rejected: 2})
}

func TestTimeoutAndLateReport(t *testing.T) {
	tr, c := tracker(t, nil)
	tr.Flag(request("a", "app"), "x", core.SeverityHigh)
	tr.Flag(request("b", "app"), "x", core.SeverityHigh)
	tr.Report(report("a", "gateway", "blocked"))
	c.at = c.at.Add(29 * time.Second)
	check(t, tr, Status{Flagged: 2, Pending: 1, Blocked: 1})
	c.at = c.at.Add(time.Second)
	check(t, tr, Status{Flagged: 2, Blocked: 1, Unconfirmed: 1})
	if _, alert := tr.Report(report("b", "gateway", "allowed")); alert == nil {
		t.Fatal("a late report of an allowed request was ignored")
	}
	check(t, tr, Status{Flagged: 2, Blocked: 1, Allowed: 1})
	c.at = c.at.Add(lateReportGrace)
	check(t, tr, Status{Flagged: 2, Blocked: 1, Allowed: 1})
	if len(tr.entries) != 0 || tr.order.Len() != 0 {
		t.Fatal("expired entries kept")
	}
}

func TestBoundsAndTenants(t *testing.T) {
	tr, _ := tracker(t, nil)
	for i := range maxTracked + 5 {
		tr.Flag(request(fmt.Sprint(i), "app"), "x", core.SeverityHigh)
	}
	if len(tr.entries) != maxTracked {
		t.Fatalf("table holds %d", len(tr.entries))
	}
	check(t, tr, Status{Flagged: maxTracked + 5, Pending: maxTracked, Unconfirmed: 5, Evicted: 5})

	tr, _ = tracker(t, nil)
	for _, id := range []string{"", strings.Repeat("a", maxIDBytes+1), "a b", "a\nb", "é"} {
		tr.Flag(request(id, "app"), "x", core.SeverityHigh)
	}
	mine := request("t", "app")
	mine.Details["tenant_id"] = "one"
	tr.Flag(mine, "x", core.SeverityHigh)
	theirs := report("t", "gateway", "blocked")
	theirs.Details["tenant_id"] = "two"
	tr.Report(theirs)
	check(t, tr, Status{Flagged: 1, Pending: 1, Untracked: 5})
	theirs.Details["tenant_id"] = "one"
	tr.Report(theirs)
	check(t, tr, Status{Flagged: 1, Blocked: 1, Untracked: 5})
}

func TestSettings(t *testing.T) {
	off, err := FromSettings("m", map[string]interface{}{"outcome_timeout_seconds": 5})
	if off != nil || err != nil {
		t.Fatalf("must be off without outcome_sources: %v %v", off, err)
	}
	off.Flag(request("a", "app"), "x", core.SeverityHigh)
	if _, alert := off.Report(report("a", "gateway", "allowed")); alert != nil || off.Status() != (Status{}) {
		t.Fatal("a disabled tracker did something")
	}
	for _, bad := range []map[string]interface{}{
		{"outcome_sources": "gateway"}, {"outcome_sources": []interface{}{}}, {"outcome_sources": []interface{}{1}},
		{"outcome_sources": []interface{}{""}}, {"outcome_sources": []interface{}{"external"}}, {"outcome_sources": []interface{}{"syslog"}},
		{"outcome_sources": make([]string, maxSources+1)},
		{"outcome_sources": []string{"g"}, "outcome_timeout_seconds": 0},
		{"outcome_sources": []string{"g"}, "outcome_timeout_seconds": 3601},
		{"outcome_sources": []string{"g"}, "outcome_timeout_seconds": "60"},
	} {
		if _, err := FromSettings("m", bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}
