package outcome

import (
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// This is a simulated application clock. No timers, connections, processes
// or live responses are involved.
func TestReceiptHistoryAccounting(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	init := clock
	s, err := FromSettings("api_fortress", map[string]any{
		"outcome_sources":         []string{"shop-receipts"},
		"outcome_timeout_seconds": 10,
	})
	if err != nil || s == nil {
		t.Fatalf("test setup: %v", err)
	}
	s.now = func() time.Time { return clock }
	report := func(id int, result string) {
		e := &core.SecurityEvent{
			Source:          "shop-receipts",
			RequestID:       fmt.Sprintf("r%d", id),
			ObservationOnly: true,
			Details:         map[string]any{ReportKey: result},
		}
		found, warning := s.Report(e)
		if (found == nil) != (warning == nil) || found != nil && (!found.ObservationOnly || !warning.ObservationOnly) {
			t.Fatal("expected observation-only results")
		}
	}
	verify := func(pending, blocked, allowed, conflict, unknown uint64) {
		t.Helper()
		status := s.Status()
		if status.Flagged != 1024 || status.Pending != pending || status.Blocked != blocked || status.Allowed != allowed || status.Contradictory != conflict || status.Unconfirmed != unknown ||
			pending+blocked+allowed+conflict+unknown != status.Flagged || status.Evicted+status.Rejected+status.Untracked != 0 {
			t.Fatalf("unexpected results after %s: %+v", clock.Sub(init), status)
		}
	}
	for i := 0; i < 1024; i++ {
		e := &core.SecurityEvent{RequestID: fmt.Sprintf("r%d", i), Source: "shop-intake", ObservationOnly: true}
		s.Flag(e, "order_quantity", core.SeverityMedium)
		s.Flag(e, "order_quantity", core.SeverityMedium)
	}
	clock = init.Add(10*time.Second - time.Nanosecond)
	verify(1024, 0, 0, 0, 0)
	clock = clock.Add(time.Nanosecond)
	verify(0, 0, 0, 0, 1024)
	// Late reports can clarify an outstanding observation during the grace period.
	for i := 0; i < 768; i++ {
		switch i % 3 {
		case 0:
			report(i, "blocked")
		case 1:
			report(i, "completed")
		case 2:
			report(i, "blocked")
			report(i, "allowed")
		}
	}
	verify(0, 256, 256, 256, 256)
	clock = init.Add(10*time.Second + lateReportGrace)
	verify(0, 256, 256, 256, 256)
	// Expired records retain their historical counts.
	for i := 0; i < 1024; i++ {
		report(i, "blocked")
	}
	verify(0, 256, 256, 256, 256)
	t.Log("histories=1024 expired=1024 late_blocked=256 late_allowed=256 conflict=256 unconfirmed=256")
}
