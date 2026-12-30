package apifortress

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/outcome"
	"github.com/rs/zerolog"
)

// A receipt from an application is a report, not proof of a completed action.
// Every input here is fictional. There is no event bus or action handler.
func TestOrderApplicationReceipts(t *testing.T) {
	const spec = "openapi: 3.1.1\ninfo: {title: Bookings, version: '1'}\npaths:\n  /shop:\n    post:\n      requestBody:\n        required: true\n        content:\n          application/json:\n            schema: {type: object, required: [copies], properties: {copies: {type: integer, minimum: 1}}}\n      responses: {'200': {description: Acknowledgement}}\n"
	schema, err := parseAPISchema([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	tracker, err := outcome.FromSettings(ModuleName, map[string]any{
		"outcome_sources":         []string{"booking-receipts"},
		"outcome_timeout_seconds": 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pipe := core.NewAlertPipeline(zerolog.Nop(), 32)
	f := &Fortress{logger: zerolog.Nop(), pipeline: pipe, outcomes: tracker}
	f.contracts.schema = schema
	f.contracts.reportUndeclared = true
	counts := map[string]int{}
	pipe.AddHandler(func(a *core.Alert) {
		if !a.ObservationOnly {
			t.Fatal("receipt produced an actionable finding")
		}
		counts[a.Type]++
	})
	// Each group shares one request ID across four distinct tenants.
	// Submit all requests before recording any reported outcome.
	type key struct {
		id, tenant string
	}
	const groups = 256
	var requests []key
	event := func(k key, source, kind string) *core.SecurityEvent {
		e := core.NewSecurityEvent(source, kind, core.SeverityInfo, "Booklet order")
		e.Source, e.RequestID, e.ObservationOnly = source, k.id, true
		e.Details = map[string]any{"tenant_id": k.tenant}
		return e
	}
	order := func(k key, quantity int) {
		e := event(k, "booking-intake", "api_request")
		e.Details["path"], e.Details["method"], e.Details["content_type"] = "/shop", "POST", "application/json"
		e.Details["body"] = fmt.Sprintf("{\"copies\":%d}", quantity)
		f.enforceContracts(e)
	}
	report := func(k key, result string) {
		e := event(k, "booking-receipts", "api_response")
		e.Details["status_code"] = 200
		if result != "" {
			e.Details[outcome.ReportKey] = result
		}
		f.handleOutcome(e)
	}
	for i := 0; i < groups; i++ {
		for j := 0; j < 4; j++ {
			k := key{fmt.Sprintf("item-%d", i), fmt.Sprintf("studio-%d", j)}
			requests = append(requests, k)
			order(k, 0)
		}
		// An ordinary order is not part of the denominator of flagged requests.
		order(key{fmt.Sprintf("quiet-%d", i), "studio-0"}, 2)
	}
	want := outcome.Status{Enabled: true, Evidence: "reported by the application", Flagged: 4 * groups, Pending: 4 * groups}
	check := func(i int) {
		t.Helper()
		if got := f.OutcomeStatus(); got != want {
			t.Fatalf("request %d: got %+v, want %+v", i, got, want)
		}
	}
	check(-1)
	for i := len(requests) - 1; i >= 0; i-- {
		k := requests[i]
		switch i % 4 {
		case 0:
			report(k, "blocked")
			report(k, "blocked")
			want.Blocked++
		case 1:
			report(k, "allowed")
			report(k, "completed")
			want.Allowed++
		case 2:
			report(k, "blocked")
			report(k, "allowed")
			report(k, "blocked")
			want.Contradictory++
		case 3:
			// An HTTP status by itself does not confirm either disposition.
			report(k, "")
			check(i)
			continue
		}
		want.Pending--
		check(i)
	}
	if got := f.Evidence()["enforcement_outcomes"]; got != want {
		t.Fatalf("module evidence diverged from tracker: %+v", got)
	}
	if counts["schema_violation"] != 4*groups || counts["flagged_request_allowed"] != groups || counts["enforcement_outcome_conflict"] != groups || len(counts) != 3 {
		t.Fatalf("unexpected observation counts: %v", counts)
	}
	t.Logf("orders=%d tracked=%d reported_blocked=%d reported_allowed=%d conflicts=%d pending=%d", 5*groups, want.Flagged, want.Blocked, want.Allowed, want.Contradictory, want.Pending)
}
