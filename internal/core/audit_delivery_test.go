package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// Audit 2026-12-22, findings 6 and 7.

func TestEveryEnforcementRecordReachesTheCloudAndChangesAreResent(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	var down atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var body struct {
			Records []CloudEnforcementRecord `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		if len(body.Records) > enforcementBatch {
			t.Errorf("batch of %d", len(body.Records))
		}
		for _, record := range body.Records {
			got[record.ID]++
		}
	}))
	defer server.Close()

	cfg := enforcementConfig("safe", false)
	cfg.Cloud.APIURL, cfg.Cloud.APIKey = server.URL, "test-key"
	re := testResponseEngine(t, cfg)
	defer re.Stop()
	reporter := &CloudReporter{cfg: cfg, engine: &Engine{ResponseEngine: re}, logger: zerolog.Nop()}

	alert := testAlertWithIP("auth_fortress", "198.51.100.7", SeverityCritical)
	// One real block followed by many skipped entries.
	for n := 0; n < 251; n++ {
		re.recordAction(alert, ResponseRule{Action: ActionBlockIP}, "198.51.100.7", ActionStatusSkipped, "rate limit exceeded", 0, nil)
	}
	sent := map[string]string{}
	down.Store(true)
	if err := reporter.reportEnforcement(sent); err == nil || len(sent) != 0 {
		t.Fatal("a failed send must leave records unsent")
	}
	down.Store(false)
	for n := 0; n < 2; n++ {
		if err := reporter.reportEnforcement(sent); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	total := len(got)
	for id, count := range got {
		if count != 1 {
			t.Fatalf("record %s sent %d times", id, count)
		}
	}
	mu.Unlock()
	if total != 251 {
		t.Fatalf("cloud received %d of 251 records", total)
	}

	oldest := re.records[0]
	oldest.Status = ActionStatusSuccess
	if err := reporter.reportEnforcement(sent); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got[oldest.ID] != 2 {
		t.Fatal("a changed status was not sent again")
	}
}

func TestWebhooksAreHeldThroughAnOutage(t *testing.T) {
	var up atomic.Bool
	var delivered sync.Map
	var failures atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			failures.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		delivered.Store(r.Header.Get("X-1SEC-Delivery-ID"), true)
	}))
	defer server.Close()

	d := NewWebhookDispatcher(zerolog.Nop(), WebhookRetryConfig{
		client: server.Client(), MaxRetries: 50, InitialBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond,
		QueueSize: 100, Workers: 2, CircuitBreaker: 3, CircuitPause: 100 * time.Millisecond, MaxHold: time.Minute,
	})
	defer d.Stop()
	ids := []string{d.Enqueue(server.URL, map[string]interface{}{"n": 0}, nil)}
	// The rest arrive with the circuit already open, which used to discard them.
	waitFor(t, "the circuit to open", func() bool { return failures.Load() >= 5 })
	for n := 1; n < 20; n++ {
		ids = append(ids, d.Enqueue(server.URL, map[string]interface{}{"n": n}, nil))
	}
	time.Sleep(150 * time.Millisecond) // outage continues
	up.Store(true)
	waitFor(t, "all held webhooks to be delivered", func() bool {
		for _, id := range ids {
			if _, ok := delivered.Load(id); !ok {
				return false
			}
		}
		return true
	})
	if left := d.GetDeadLetters(0); len(left) != 0 {
		t.Fatalf("%d deliveries were discarded", len(left))
	}
}

func TestWebhookHoldIsBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	d := NewWebhookDispatcher(zerolog.Nop(), WebhookRetryConfig{
		client: server.Client(), MaxRetries: 1000, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
		QueueSize: 10, Workers: 1, CircuitBreaker: 2, CircuitPause: 20 * time.Millisecond, MaxHold: 100 * time.Millisecond,
	})
	defer d.Stop()
	d.Enqueue(server.URL, map[string]interface{}{}, nil)
	waitFor(t, "the delivery to give up", func() bool { return len(d.GetDeadLetters(0)) == 1 })
}
