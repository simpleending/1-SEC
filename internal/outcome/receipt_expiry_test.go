package outcome

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// All examples are local, synthetic application receipts on a fixed clock.
// A request stays in the grace period until, but not including, its deadline.
func receiptClock(t testing.TB) (*Tracker, *time.Time) {
	t.Helper()
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tracker, err := FromSettings("api_fortress", map[string]any{
		"outcome_sources":         []string{"order-desk"},
		"outcome_timeout_seconds": 10,
	})
	if err != nil || tracker == nil {
		t.Fatalf("setting up report fixture: %v", err)
	}
	tracker.now = func() time.Time { return clock }
	return tracker, &clock
}

func deskEvent(n int, result string) *core.SecurityEvent {
	e := &core.SecurityEvent{Source: "bookshop", RequestID: fmt.Sprintf("order-%d", n), ObservationOnly: true}
	if result != "" {
		e.Source = "order-desk"
		e.Details = map[string]any{ReportKey: result}
	}
	return e
}

func TestReceiptCutoff(t *testing.T) {
	// Reading the dashboard a moment before expiration must not extend the
	// deadline of later reports or keep two distinct orders in the same slot.
	for _, stage := range []string{"earlier", "deadline", "later", "reuse", "settled"} {
		t.Run(stage, func(t *testing.T) {
			s, clock := receiptClock(t)
			order := deskEvent(1, "")
			s.Flag(order, "copies", core.SeverityMedium)
			if stage == "settled" {
				s.Report(deskEvent(1, "allowed"))
			}
			end := clock.Add(s.timeout + lateReportGrace)
			*clock = end.Add(-time.Nanosecond)
			before := s.Status()
			if before.Pending != 0 || before.Flagged != 1 || before.Allowed+before.Unconfirmed != 1 {
				t.Fatalf("before cutoff: %+v", before)
			}
			switch stage {
			case "earlier":
				s.Report(deskEvent(1, "blocked"))
				if got := s.Status(); got.Blocked != 1 || got.Unconfirmed != 0 {
					t.Fatalf("inside grace: %+v", got)
				}
			case "reuse":
				*clock = end
				s.Flag(order, "copies", core.SeverityMedium)
				if got := s.Status(); got.Flagged != 2 || got.Pending != 1 || got.Unconfirmed != 1 || got.Evicted != 0 {
					t.Fatalf("reused ID after cutoff: %+v", got)
				}
				s.Report(deskEvent(1, "blocked"))
				if got := s.Status(); got.Flagged != 2 || got.Pending != 0 || got.Blocked != 1 || got.Unconfirmed != 1 {
					t.Fatalf("new order: %+v", got)
				}
			default:
				*clock = end
				if stage == "later" {
					*clock = end.Add(500 * time.Millisecond)
				}
				event, notice := s.Report(deskEvent(1, "blocked"))
				if got := s.Status(); got != before || notice != nil || event != nil {
					t.Fatalf("expired receipt changed history: before=%+v after=%+v", before, got)
				}
			}
		})
	}
}

func TestReceiptCapacityCutoff(t *testing.T) {
	s, clock := receiptClock(t)
	first := *clock
	add := func(start, n int) {
		for i := start; i < start+n; i++ {
			s.Flag(deskEvent(i, ""), "copies", core.SeverityMedium)
		}
	}
	add(0, maxTracked)
	*clock = first.Add(s.timeout + lateReportGrace - time.Nanosecond)
	if got := s.Status(); got.Unconfirmed != maxTracked {
		t.Fatalf("before expiration: %+v", got)
	}
	*clock = clock.Add(time.Nanosecond)
	add(maxTracked, 1)
	if got := s.Status(); got.Evicted != 0 || got.Pending != 1 || got.Unconfirmed != maxTracked || len(s.entries) != 1 {
		t.Fatalf("expiration counted as early eviction: %+v", got)
	}
	add(maxTracked+1, maxTracked)
	if got := s.Status(); got.Evicted != 1 || got.Pending != maxTracked || got.Unconfirmed != maxTracked+1 || len(s.entries) != maxTracked {
		t.Fatalf("capacity eviction: %+v", got)
	}
	*clock = clock.Add(s.timeout)
	if got := s.Status(); got.Pending != 0 || got.Unconfirmed != maxTracked*2+1 || got.Flagged != got.Unconfirmed {
		t.Fatalf("after capacity turnover: %+v", got)
	}
}

func TestReceiptStaggeredExpiry(t *testing.T) {
	s, clock := receiptClock(t)
	first := *clock
	const n = 128
	for i := 0; i < n; i++ {
		*clock = first.Add(time.Duration(i) * time.Millisecond)
		s.Flag(deskEvent(i, ""), "copies", core.SeverityMedium)
		if i%2 == 0 {
			s.Report(deskEvent(i, "blocked"))
		}
	}
	for i := 0; i < n; i++ {
		*clock = first.Add(s.timeout + time.Duration(i)*time.Millisecond)
		got := s.Status()
		elapsed := uint64((i + 1) / 2)
		if got.Flagged != n || got.Unconfirmed != elapsed || got.Blocked != n/2 || got.Pending != n/2-elapsed {
			t.Fatalf("at timeout %d: %+v", i, got)
		}
	}
	for i := 0; i < n; i++ {
		*clock = first.Add(s.timeout + lateReportGrace + time.Duration(i)*time.Millisecond)
		s.Report(deskEvent(i, "blocked"))
		got := s.Status()
		if got.Unconfirmed != n/2 || got.Blocked != n/2 || len(s.entries) != n-i-1 {
			t.Fatalf("at cutoff %d: %+v", i, got)
		}
	}
}

func TestReceiptHistoryConcurrent(t *testing.T) {
	s, _ := receiptClock(t)
	const n = 128
	var wg sync.WaitGroup
	for k := 0; k < 8; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n; i++ {
				s.Flag(deskEvent(i, ""), "copies", core.SeverityMedium)
				s.Report(deskEvent(i, "blocked"))
				s.Status()
			}
		}()
	}
	wg.Wait()
	if got := s.Status(); got.Flagged != n || got.Blocked != n || got.Rejected+got.Evicted+got.Untracked != 0 {
		t.Fatalf("duplicate receipts: %+v", got)
	}
}

func BenchmarkReceiptStatus(b *testing.B) {
	for _, n := range []int{0, 4096} {
		b.Run(fmt.Sprintf("Grace%d", n), func(b *testing.B) {
			s, clock := receiptClock(b)
			for i := 0; i < n; i++ {
				s.Flag(deskEvent(i, ""), "copies", core.SeverityMedium)
			}
			*clock = clock.Add(s.timeout)
			s.Flag(deskEvent(n, ""), "copies", core.SeverityMedium)
			if got := s.Status(); got.Unconfirmed != uint64(n) || got.Pending != 1 {
				b.Fatal(got)
			}
			b.ReportAllocs()
			for b.Loop() {
				s.Status()
			}
		})
	}
}
