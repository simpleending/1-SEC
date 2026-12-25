package core

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

func makeAlertForBatcher(module, sourceIP string, severity Severity) *Alert {
	return &Alert{
		ID:       uuid.New().String(),
		Module:   module,
		Severity: severity,
		Title:    "Test Alert",
		Metadata: map[string]interface{}{"source_ip": sourceIP},
	}
}

func TestAlertBatcher_BatchesAlerts(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{
		WindowDuration: 200 * time.Millisecond,
		MaxBatchSize:   50,
		Enabled:        true,
	}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	var flushed atomic.Int32
	batcher.AddHandler(func(batch *BatchedNotification) {
		flushed.Store(int32(batch.AlertCount))
	})

	// Ingest 5 alerts from same module+IP
	for i := 0; i < 5; i++ {
		batched := batcher.Ingest(makeAlertForBatcher("injection_shield", "10.0.0.1", SeverityHigh))
		if !batched {
			t.Error("expected alert to be batched")
		}
	}

	// Wait for window to flush
	time.Sleep(500 * time.Millisecond)

	if flushed.Load() != 5 {
		t.Errorf("expected batch of 5, got %d", flushed.Load())
	}
}

func TestAlertBatcher_FlushOnMaxSize(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{
		WindowDuration: 10 * time.Second, // long window
		MaxBatchSize:   3,                // small batch
		Enabled:        true,
	}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	var flushed atomic.Int32
	batcher.AddHandler(func(batch *BatchedNotification) {
		flushed.Store(int32(batch.AlertCount))
	})

	for i := 0; i < 3; i++ {
		batcher.Ingest(makeAlertForBatcher("network", "10.0.0.2", SeverityMedium))
	}

	time.Sleep(300 * time.Millisecond)

	if flushed.Load() != 3 {
		t.Errorf("expected flush at max size 3, got %d", flushed.Load())
	}
}

func TestAlertBatcher_SeparateBatches(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{
		WindowDuration: 200 * time.Millisecond,
		MaxBatchSize:   50,
		Enabled:        true,
	}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	var batchCount atomic.Int32
	batcher.AddHandler(func(batch *BatchedNotification) {
		batchCount.Add(1)
	})

	// Different modules should create separate batches
	batcher.Ingest(makeAlertForBatcher("module_a", "10.0.0.1", SeverityHigh))
	batcher.Ingest(makeAlertForBatcher("module_b", "10.0.0.1", SeverityHigh))

	time.Sleep(500 * time.Millisecond)

	if batchCount.Load() != 2 {
		t.Errorf("expected 2 separate batches, got %d", batchCount.Load())
	}
}

func TestAlertBatcher_Disabled(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{Enabled: false}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	batched := batcher.Ingest(makeAlertForBatcher("test", "10.0.0.1", SeverityHigh))
	if batched {
		t.Error("expected false when batcher is disabled")
	}
}

func TestAlertBatcher_SeverityTracking(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{
		WindowDuration: 200 * time.Millisecond,
		MaxBatchSize:   50,
		Enabled:        true,
	}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	highestSevCh := make(chan Severity, 1)
	batcher.AddHandler(func(batch *BatchedNotification) {
		highestSevCh <- batch.HighestSev
	})

	batcher.Ingest(makeAlertForBatcher("test", "10.0.0.1", SeverityLow))
	batcher.Ingest(makeAlertForBatcher("test", "10.0.0.1", SeverityCritical))
	batcher.Ingest(makeAlertForBatcher("test", "10.0.0.1", SeverityMedium))

	select {
	case highestSev := <-highestSevCh:
		if highestSev != SeverityCritical {
			t.Errorf("expected highest severity CRITICAL, got %s", highestSev.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for batch flush")
	}
}

func TestAlertBatcher_Stats(t *testing.T) {
	logger := zerolog.Nop()
	cfg := AlertBatcherConfig{
		WindowDuration: 5 * time.Second,
		MaxBatchSize:   50,
		Enabled:        true,
	}

	batcher := NewAlertBatcher(logger, cfg)
	defer batcher.Stop()

	batcher.Ingest(makeAlertForBatcher("test", "10.0.0.1", SeverityHigh))

	stats := batcher.Stats()
	if stats["enabled"] != true {
		t.Error("expected enabled=true")
	}
	if stats["active_batches"].(int) != 1 {
		t.Errorf("expected 1 active batch, got %v", stats["active_batches"])
	}
}

func TestAlertBatcherStopSendsWhatItHolds(t *testing.T) {
	batcher := NewAlertBatcher(zerolog.Nop(), AlertBatcherConfig{Enabled: true, WindowDuration: time.Hour, MaxBatchSize: 3})
	var sent atomic.Int32
	batcher.AddHandler(func(b *BatchedNotification) { sent.Add(int32(b.AlertCount)) })
	for range 7 { // two full batches and one left open
		if !batcher.Ingest(makeAlertForBatcher("m", "10.0.0.1", SeverityHigh)) {
			t.Fatal("not batched")
		}
	}
	batcher.Stop()
	if sent.Load() != 7 {
		t.Fatalf("%d of 7 alerts were sent", sent.Load())
	}
	if batcher.Ingest(makeAlertForBatcher("m", "10.0.0.1", SeverityHigh)) {
		t.Fatal("a stopped batcher kept an alert")
	}
}

func TestAlertBatcherLimitsOpenBatches(t *testing.T) {
	batcher := NewAlertBatcher(zerolog.Nop(), AlertBatcherConfig{Enabled: true, WindowDuration: time.Hour})
	defer batcher.Stop()
	for i := range maxOpenBatches {
		batcher.Ingest(makeAlertForBatcher("m", fmt.Sprint(i), SeverityHigh))
	}
	if batcher.Ingest(makeAlertForBatcher("m", "one more", SeverityHigh)) || !batcher.Ingest(makeAlertForBatcher("m", "0", SeverityHigh)) {
		t.Fatal("a new address must be sent alone, a known one must join its batch")
	}
}

func TestEngineSendsOneSummaryPerBatch(t *testing.T) {
	for batching, want := range map[bool]int{false: 4, true: 1} {
		cfg := DefaultConfig()
		cfg.Bus.DataDir = t.TempDir()
		cfg.Alerts.WebhookURLs = []string{"http://10.0.0.5/hook"} // refused without a connection
		cfg.Enforcement = &EnforcementConfig{AlertBatching: &AlertBatcherConfig{Enabled: batching, WindowDuration: time.Hour}}
		engine, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for range 4 {
			engine.Pipeline.Process(makeAlertForBatcher("m", "10.0.0.1", SeverityHigh))
		}
		if engine.AlertBatcher != nil {
			engine.AlertBatcher.Stop()
		}
		for end := time.Now().Add(5 * time.Second); engine.AlertWebhooks.Stats()["dead_letters"] != want && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		if got := engine.AlertWebhooks.Stats()["dead_letters"]; got != want {
			t.Errorf("batching %v: %v messages, want %d", batching, got, want)
		}
		engine.AlertWebhooks.Stop()
	}
}

func TestChatGetsSeriousAlertsAtOnceAndTheRestAsOneSummary(t *testing.T) {
	b := newChatBatcher(zerolog.Nop())
	var summaries []*BatchedNotification
	b.AddHandler(func(n *BatchedNotification) { summaries = append(summaries, n) })
	atOnce := 0
	send := func(module, ip string, severity Severity) {
		if !b.Ingest(makeAlertForBatcher(module, ip, severity)) {
			atOnce++
		}
	}
	for i := range 500 {
		send("injection_shield", fmt.Sprintf("203.0.113.%d", i%200), SeverityHigh)
	}
	send("ransomware", "203.0.113.1", SeverityCritical)       // another module
	send("injection_shield", "203.0.113.1", SeverityCritical) // more serious
	send("injection_shield", "203.0.113.1", SeverityCritical)
	if atOnce != 3 {
		t.Errorf("%d alerts were sent at once, want 3", atOnce)
	}
	b.Stop()
	if len(summaries) != 1 || summaries[0].AlertCount != 500 || summaries[0].SourceIP != "several" || summaries[0].SeverityCounts["CRITICAL"] != 1 {
		t.Errorf("summaries %+v", summaries)
	}
}

func TestEngineGroupsOnlyForChats(t *testing.T) {
	for _, c := range []struct {
		urls    []string
		setting *AlertBatcherConfig
		batcher bool
	}{
		{[]string{"https://soc.example.com/x"}, nil, false},
		{[]string{"https://soc.example.com/x", "https://hooks.slack.com/services/T0/B0/x"}, nil, true},
		{[]string{"https://hooks.slack.com/services/T0/B0/x"}, &AlertBatcherConfig{}, false},
		{[]string{"https://soc.example.com/x"}, &AlertBatcherConfig{Enabled: true}, true},
	} {
		cfg := DefaultConfig()
		cfg.Bus.DataDir, cfg.Alerts.WebhookURLs = t.TempDir(), c.urls
		cfg.Enforcement = &EnforcementConfig{AlertBatching: c.setting}
		e, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if (e.AlertBatcher != nil) != c.batcher || e.AlertBatcher != nil && e.AlertBatcher.chat != (c.setting == nil) {
			t.Errorf("%v with %+v: %+v", c.urls, c.setting, e.AlertBatcher)
		}
		if e.AlertBatcher != nil {
			e.AlertBatcher.Stop()
		}
		e.AlertWebhooks.Stop()
	}
}

func TestASummaryIsOnlyAsSeriousAsItsAlerts(t *testing.T) {
	b := newChatBatcher(zerolog.Nop())
	var got *BatchedNotification
	b.AddHandler(func(n *BatchedNotification) { got = n })
	b.Ingest(makeAlertForBatcher("m", "203.0.113.1", SeverityCritical)) // sent at once
	for range 3 {
		b.Ingest(makeAlertForBatcher("m", "203.0.113.1", SeverityLow))
	}
	b.Stop()
	if got == nil || got.HighestSev != SeverityLow || got.AlertCount != 3 {
		t.Errorf("%+v", got)
	}
}
