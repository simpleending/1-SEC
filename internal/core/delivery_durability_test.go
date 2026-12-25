package core

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + what)
		}
	}
}

func filesIn(t *testing.T, parts ...string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func quickRetries(s *httptest.Server) WebhookRetryConfig {
	c := DefaultWebhookRetryConfig()
	c.client, c.QueueSize, c.MaxRetries = s.Client(), 10, 1
	c.InitialBackoff, c.MaxBackoff = time.Millisecond, time.Millisecond
	c.CircuitPause, c.MaxHold = 20*time.Millisecond, 50*time.Millisecond
	return c
}

func TestStoredDeliveriesOutliveALongOutage(t *testing.T) {
	var up atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer s.Close()
	d, dir := NewWebhookDispatcher(zerolog.Nop(), quickRetries(s)), t.TempDir()
	defer d.Stop()
	d.maxDL = 20
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	const total = 100 // ten times the queue
	for range total {
		d.Enqueue(s.URL, map[string]any{"a": 1}, nil)
		time.Sleep(time.Millisecond)
	}
	eventually(t, "every delivery stored", func() bool { return filesIn(t, dir, "pending") >= total })
	time.Sleep(500 * time.Millisecond) // ten times MaxHold
	if n := filesIn(t, dir, "pending"); n != total {
		t.Fatalf("%d of %d deliveries left during the outage", n, total)
	}
	up.Store(true)
	eventually(t, "deliveries after the outage", func() bool { return filesIn(t, dir, "pending") == 0 })
	if got := d.Stats()["delivered"].(uint64); got != total {
		t.Fatalf("%d of %d delivered", got, total)
	}
}

func TestStoredBacklogDoesNotRejectNewAlerts(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(2 * time.Millisecond) }))
	defer s.Close()
	dir := t.TempDir()
	spool, err := openWebhookSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	for range 60 {
		if err := spool.add(&WebhookDelivery{ID: uuid.NewString(), URL: s.URL, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	d := NewWebhookDispatcher(zerolog.Nop(), quickRetries(s))
	defer d.Stop()
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		d.Enqueue(s.URL, map[string]any{"new": true}, nil)
	}
	eventually(t, "backlog", func() bool { return d.Stats()["delivered"].(uint64) == 65 })
	if n := len(d.GetDeadLetters(0)); n != 0 {
		t.Fatalf("%d new alerts were rejected", n)
	}
}

func TestDeadLettersOnDiskAreNeverDroppedForMemory(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer s.Close()
	d, dir := NewWebhookDispatcher(zerolog.Nop(), quickRetries(s)), t.TempDir()
	d.maxDL = 10
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	for i := range 30 {
		d.Enqueue(s.URL, map[string]any{"i": i}, nil)
		eventually(t, "dead letter", func() bool { return filesIn(t, dir, "dead") == i+1 })
	}
	d.Stop()
}

func TestStopStoresAcceptedDeliveries(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer s.Close()
	cfg := quickRetries(s)
	cfg.QueueSize = 200
	d, dir := NewWebhookDispatcher(zerolog.Nop(), cfg), t.TempDir()
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		d.Enqueue(s.URL, map[string]any{}, nil)
	}
	d.Stop()
	if n := filesIn(t, dir, "pending"); n != 100 {
		t.Fatalf("%d of 100 kept", n)
	}
}

func TestFailedReviewWriteDoesNotDamageTheFile(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenAlertReviews(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Add(AlertReview{AlertID: "a"}); err != nil {
		t.Fatal(err)
	}
	// A full disk can store part of a line and then report an error.
	real := appendReview
	defer func() { appendReview = real }()
	appendReview = func(path string, line []byte) error {
		_ = real(path, line[:10])
		return errors.New("disk full")
	}
	if err := j.Add(AlertReview{AlertID: "b"}); err == nil {
		t.Fatal("the failed write was reported as saved")
	}
	appendReview = real
	if err := j.Add(AlertReview{AlertID: "c"}); err != nil {
		t.Fatal(err)
	}
	again, err := OpenAlertReviews(dir)
	if err != nil || len(again.Recent(9)) != 2 {
		t.Fatalf("%v, %d reviews", err, len(again.Recent(9)))
	}
}

func TestDamagedReviewFileDoesNotStopTheEngine(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Alerts.ReviewDir, cfg.Bus.DataDir = t.TempDir(), t.TempDir()
	path := filepath.Join(cfg.Alerts.ReviewDir, "alert-reviews.jsonl")
	if err := os.WriteFile(path, []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Shutdown()
	if err := e.Reviews.Add(AlertReview{AlertID: "a"}); err == nil {
		t.Fatal("a review was accepted without being saved")
	}
	if data, _ := os.ReadFile(path); string(data) != "broken\n" {
		t.Fatal("the damaged file was changed")
	}
}

func TestReviewFileRotatesAtItsLimit(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenAlertReviews(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Add(AlertReview{AlertID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(j.path, maxReviewFileSize); err != nil {
		t.Fatal(err)
	}
	if err := j.Add(AlertReview{AlertID: "b"}); err != nil || filesIn(t, dir) != 2 {
		t.Fatalf("%v, %d files", err, filesIn(t, dir))
	}
	if _, err := OpenAlertReviews(dir); err != nil {
		t.Fatal(err)
	}
}

func TestUserChainDoesNotHideAddressChain(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 100)
	tc := NewThreatCorrelator(zerolog.Nop(), p, nil)
	ingest := func(module, ip, user string) {
		ev := NewSecurityEvent(module, "x", SeverityHigh, "s")
		ev.SourceIP = ip
		ev.Details["user_id"] = user
		a := NewAlert(ev, "t", "d")
		a.Metadata["source_ip"] = ip
		tc.Ingest(a)
	}
	ingest("auth_fortress", "198.51.100.1", "alice")
	ingest("network_guardian", "203.0.113.9", "alice")
	ingest("auth_fortress", "203.0.113.9", "bob")
	for _, a := range p.GetAlerts(SeverityInfo, 100) {
		if a.Metadata["source_ip"] == "203.0.113.9" {
			return
		}
	}
	t.Fatal("the chain for the shared address was not reported")
}

func TestOversizedLiveViewIsReduced(t *testing.T) {
	v := LiveView{Version: "1", Modules: []LiveModule{{Name: "m", Checks: []LiveCheck{{"a", strings.Repeat("x", 5000)}}}}, Log: []LiveLog{{Message: "m"}}}
	full, _ := v.encode(1 << 20)
	small, err := v.encode(2000)
	if err != nil || len(full) < 5000 || len(small) > 2000 || !strings.Contains(string(small), `"clipped":true`) || len(v.Modules[0].Checks) != 1 {
		t.Fatalf("%v: %d and %d bytes", err, len(full), len(small))
	}
}
