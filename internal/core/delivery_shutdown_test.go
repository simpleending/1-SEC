package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

func answering(t *testing.T, code int) (*httptest.Server, *atomic.Int64) {
	hits := &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(code) }))
	t.Cleanup(s.Close)
	return s, hits
}

func storing(t *testing.T, s *httptest.Server, dir string, targets ...string) *WebhookDispatcher {
	t.Helper()
	d := NewWebhookDispatcher(zerolog.Nop(), quickRetries(s))
	if err := d.storeIn(dir, targets...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)
	return d
}

func TestAlertsRaisedDuringShutdownAreKept(t *testing.T) {
	s, _ := answering(t, http.StatusServiceUnavailable)
	dir := t.TempDir()
	d := storing(t, s, dir)
	var senders sync.WaitGroup
	for range 4 {
		senders.Go(func() {
			for range 50 {
				d.Enqueue(s.URL, map[string]any{}, nil)
			}
		})
	}
	d.Stop()
	senders.Wait()
	if n := filesIn(t, dir, "pending"); n != 200 {
		t.Fatalf("%d of 200 deliveries kept", n)
	}
}

// lastWords raises its only alert while it stops.
type lastWords struct{ pipeline *AlertPipeline }

func (*lastWords) Name() string                                                    { return "last_words" }
func (*lastWords) Description() string                                             { return "test" }
func (*lastWords) Start(context.Context, *EventBus, *AlertPipeline, *Config) error { return nil }
func (*lastWords) HandleEvent(*SecurityEvent) error                                { return nil }
func (*lastWords) EventTypes() []string                                            { return []string{"none"} }
func (m *lastWords) Stop() error {
	m.pipeline.Process(NewAlert(NewSecurityEvent("last_words", "x", SeverityHigh, "x"), "raised at stop", "x"))
	return nil
}

func TestEngineDeliversAlertsRaisedWhileItStops(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus.DataDir, cfg.Alerts.DeliveryDir = t.TempDir(), t.TempDir()
	cfg.Alerts.WebhookURLs = []string{"https://127.0.0.1:1/hook"}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Registry.Register(&lastWords{pipeline: e.Pipeline}); err != nil {
		t.Fatal(err)
	}
	if err := e.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if n := filesIn(t, cfg.Alerts.DeliveryDir, "alerts", "pending"); n != 1 {
		t.Fatalf("%d alerts kept, want the one raised by the stopping module", n)
	}
}

func TestBurstIsStoredWithoutDeadLetters(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(20 * time.Millisecond) }))
	defer s.Close()
	d := storing(t, s, t.TempDir())
	const total = 3000
	for range total {
		d.Enqueue(s.URL, map[string]any{"title": "x"}, nil)
	}
	d.Stop()
	if n := len(d.GetDeadLetters(0)); n != 0 {
		t.Fatalf("%d deliveries were given up without being sent", n)
	}
	if got := d.Stats()["delivered"].(uint64) + uint64(filesIn(t, d.spool.dir, "pending")); got < total {
		t.Fatalf("%d of %d deliveries accounted for", got, total)
	}
}

func TestFullDeadLetterFolderDoesNotRepeatRefusedDeliveries(t *testing.T) {
	s, hits := answering(t, http.StatusNotFound)
	dir := t.TempDir()
	d := storing(t, s, dir)
	d.spool.mu.Lock()
	d.spool.dead = maxSpooledDeliveries
	d.spool.mu.Unlock()
	for range 5 {
		d.Enqueue(s.URL, map[string]any{}, nil)
	}
	eventually(t, "refusals", func() bool { return len(d.GetDeadLetters(0)) == 5 && filesIn(t, dir, "pending") == 0 })
	d.Stop()
	before := hits.Load()
	storing(t, s, dir)
	time.Sleep(200 * time.Millisecond)
	if hits.Load() != before {
		t.Fatal("refused deliveries were sent again after a restart")
	}
}

func TestStoredDeliveriesThatCannotWorkAreGivenUp(t *testing.T) {
	moved, _ := answering(t, http.StatusMovedPermanently)
	down, _ := answering(t, http.StatusServiceUnavailable)
	for name, delivery := range map[string]*WebhookDelivery{
		"redirect":   {URL: moved.URL, CreatedAt: time.Now()},
		"scheme":     {URL: "gopher://example.com/x", CreatedAt: time.Now()},
		"a week old": {URL: down.URL, CreatedAt: time.Now().Add(-8 * 24 * time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			spool, err := openWebhookSpool(dir)
			if err != nil {
				t.Fatal(err)
			}
			delivery.ID = uuid.NewString()
			if err := spool.add(delivery); err != nil {
				t.Fatal(err)
			}
			storing(t, moved, dir)
			eventually(t, "dead letter", func() bool { return filesIn(t, dir, "dead") == 1 && filesIn(t, dir, "pending") == 0 })
		})
	}
}

func TestNothingIsSentToARemovedAddress(t *testing.T) {
	old, oldHits := answering(t, http.StatusOK)
	kept, keptHits := answering(t, http.StatusOK)
	dir := t.TempDir()
	spool, err := openWebhookSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{old.URL, kept.URL} {
		if err := spool.add(&WebhookDelivery{ID: uuid.NewString(), URL: url, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	storing(t, kept, dir, kept.URL)
	eventually(t, "delivery", func() bool { return keptHits.Load() == 1 && filesIn(t, dir, "pending") == 0 })
	if oldHits.Load() != 0 || filesIn(t, dir, "dead") != 1 {
		t.Fatalf("%d requests to the removed address, %d dead letters", oldHits.Load(), filesIn(t, dir, "dead"))
	}
}

func TestRetryIsRefusedWhenItCannotBeStored(t *testing.T) {
	s, _ := answering(t, http.StatusNotFound)
	dir := t.TempDir()
	d := storing(t, s, dir)
	id := d.Enqueue(s.URL, map[string]any{}, nil)
	eventually(t, "dead letter", func() bool { return filesIn(t, dir, "dead") == 1 })
	d.spool.mu.Lock()
	d.spool.pending = maxSpooledDeliveries
	d.spool.mu.Unlock()
	if d.RetryDeadLetter(id) || len(d.GetDeadLetters(0)) != 1 {
		t.Fatal("the dead letter left the list although it could not be stored")
	}
}

func TestReviewsStayVisibleAfterANewFileAndRestart(t *testing.T) {
	dir := t.TempDir()
	line := func(id string) []byte {
		data, _ := json.Marshal(AlertReview{AlertID: id})
		return append(data, '\n')
	}
	for stamp, id := range map[string]string{"20261201T000000.000000000": "older", "20261220T000000.000000000": "newer"} {
		if err := os.WriteFile(filepath.Join(dir, "alert-reviews.jsonl."+stamp), line(id), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "alert-reviews.jsonl"), line("now"), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := OpenAlertReviews(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, r := range j.Recent(10) {
		got += fmt.Sprint(r.AlertID, " ")
	}
	if got != "now newer " {
		t.Fatalf("reviews after restart: %s", got)
	}
}
