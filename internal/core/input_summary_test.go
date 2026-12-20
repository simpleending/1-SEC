package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestInputEvidenceResponseBoundary(t *testing.T) {
	mock := &mockExecutor{}
	re := &ResponseEngine{ctx: context.Background(), cfg: &Config{}, logger: zerolog.Nop(), maxRecords: 10,
		policies:  map[string]*ResponsePolicy{"network_guardian": {Enabled: true, Actions: []ResponseRule{{Action: ActionBlockIP}}}},
		executors: map[ActionType]ActionExecutor{ActionBlockIP: mock}, cooldowns: map[string]time.Time{}}
	for _, observed := range []bool{true, false} {
		e := NewSecurityEvent("network_guardian", "ip_reputation", SeverityHigh, "fixture")
		e.ObservationOnly = observed
		e.SourceIP = "192.0.2.4"
		re.HandleAlertForTest(NewAlert(e, "Review", "fixture"))
		if observed && mock.callCount != 0 {
			t.Fatal("observations triggered execution")
		}
	}
	if mock.callCount != 1 {
		t.Fatal("control failed")
	}
}
func TestInputEvidenceConcurrent(t *testing.T) {
	var m InputMonitor
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.RecordInput(InputReported)
				m.RecordInput(InputMissing)
				s := m.InputSummary()
				if s.Samples != s.Reported+s.Missing {
					t.Error("torn snapshot")
					return
				}
				*s.LastReceipt = time.Time{}
			}
		}()
	}
	wg.Wait()
	if s := m.InputSummary(); s.Samples != 1600 || s.LastReceipt.IsZero() {
		t.Fatal(s)
	}
}
func TestInputEvidenceAgeAndCount(t *testing.T) {
	n := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	e := NewSecurityEvent("example", "report", SeverityInfo, "review")
	for _, tc := range []struct {
		at   string
		want InputState
	}{
		{"", InputMissing}, {"unknown", InputInconsistent}, {"2026-01-03T00:00:01Z", InputInconsistent}, {"2026-01-02T00:00:00Z", InputReported}, {"2026-01-01T23:59:59Z", InputStale},
	} {
		e.Details["at"] = tc.at
		if got := ReportAge(e, "at", n, 24*time.Hour); got != tc.want {
			t.Fatal(got)
		}
	}
	for _, raw := range []any{0.1, -1, int64(-1), float64(1 << 53), "1", nil} {
		e.Details["count"] = raw
		if _, ok := InputCount(e, "count"); ok {
			t.Fatal("invalid count")
		}
	}
}
