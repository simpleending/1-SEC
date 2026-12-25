package core

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func activityFixture(kind string) *SecurityEvent {
	e := NewSecurityEvent("calendar", kind, SeverityInfo, "private-summary")
	e.Details = map[string]any{"tenant_id": "example-private", "host_id": "machine-private", "workload_id": "calendar-private", "process_id": "34", "process_start_time": "2026-01-02T02:00:00Z"}
	return e
}
func TestActivityLocalLinkAndReceiptWindow(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	now := time.Now()
	tc.activity.now = func() time.Time { return now }
	e := activityFixture("process_start")
	tc.Observe(e)
	a := NewAlert(NewDerivedEvent(e, "runtime_watcher", "notice", SeverityInfo, "private-summary"), "notice", "notice")
	tc.Ingest(a)
	child := activityFixture("process_exec")
	child.Details["process_id"] = "91"
	child.Details["parent_process_id"] = "34"
	child.Details["parent_process_start_time"] = "2026-01-02T03:00:00+01:00"
	tc.Observe(child)
	f := activityFixture("network_connection")
	tc.Observe(f)
	tc.Observe(f)
	s := tc.Status()
	if s.ActiveSources != 0 || s.Activity.Total != 1 || s.Activity.Duplicates != 1 || s.Activity.Groups[0].Samples != 3 || s.Activity.Groups[0].AlertIDs[0] != a.ID {
		t.Fatal(s.Activity)
	}
	data, _ := json.Marshal(s.Activity)
	if strings.Contains(string(data), "private") {
		t.Fatal("raw context escaped")
	}
	data, _ = json.Marshal(e)
	var decoded SecurityEvent
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.activity.seq != 0 {
		t.Fatal("local pointer survived wire")
	}
	now = now.Add(activityWindow)
	if tc.Status().Activity.Retained != 0 {
		t.Fatal("expired evidence retained")
	}
}
func TestActivityIsolation(t *testing.T) {
	for _, field := range []string{"tenant_id", "host_id", "workload_id", "process_start_time", "process_id", "observation_only", "missing", "sensor"} {
		tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
		tc.Observe(activityFixture("process_start"))
		e := activityFixture("network_connection")
		switch field {
		case "observation_only":
			e.ObservationOnly = true
		case "missing":
			delete(e.Details, "tenant_id")
		case "sensor":
			e.Sensor = &SensorEvidence{HostID: "machine-private"}
		case "process_start_time":
			e.Details[field] = "2026-01-02T02:01:00Z"
		case "process_id":
			e.Details[field] = json.Number("34.1")
		default:
			e.Details[field] = "other"
		}
		tc.Observe(e)
		if tc.Status().Activity.Total != 0 {
			t.Fatal(field)
		}
	}
}
func TestActivitySeparateSessionsAndRuns(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	for i, k := range []string{"login_success", "agent_action", "http_request"} {
		e := activityFixture(k)
		delete(e.Details, "process_id")
		e.Details["session_id"] = "session"
		e.Details["principal_id"] = "reader"
		if i > 0 {
			e.Details["agent_id"] = "assistant"
			e.Details["run_id"] = "first"
		}
		tc.Observe(e)
	}
	if tc.Status().Activity.Total != 2 {
		t.Fatal("expected both relationships")
	}
}
func TestActivityBoundedConcurrent(t *testing.T) {
	tc := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := 0; i < 1100; i++ {
				e := activityFixture("network_connection")
				tc.Observe(e)
				tc.submit(NewAlert(e, "sample", "sample"))
				if i%200 == 0 {
					_ = tc.Status()
				}
			}
		})
	}
	wg.Wait()
	s := tc.Status().Activity
	if s.Evicted != 4400-activityLimit || s.Retained != activityLimit || len(tc.activity.seen) != activityLimit {
		t.Fatal(s)
	}
	// The alerts above name a host, so they are queued too. Start from empty.
	for len(tc.pending) > 0 {
		<-tc.pending
	}
	before := tc.Status().SourceQueueDrops
	for i := 0; i < cap(tc.pending)+1; i++ {
		tc.submit(testAlertWithIP("example", "192.0.2.1", SeverityMedium))
	}
	if tc.Status().SourceQueueDrops != before+1 {
		t.Fatal("missing queue loss evidence")
	}
}
func TestCorrelatorCallbackCanReadStatus(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 100)
	tc := NewThreatCorrelator(zerolog.Nop(), p, nil)
	done := make(chan bool, 4)
	p.AddHandler(func(a *Alert) { done <- tc.Status().ActiveSources == 1 && a.ObservationOnly })
	go func() {
		for _, m := range []string{"a", "b", "c"} {
			tc.Ingest(testAlertWithIP(m, "192.0.2.5", SeverityMedium))
		}
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("unexpected action authority")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nested callback blocked")
	}
}
