package core

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

func reportFixtureBus(t *testing.T) *EventBus {
	t.Helper()
	b, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func reportFixtureAlert(label string) *Alert {
	ev := NewSecurityEvent("fixture", "ordinary_note", SeverityInfo, "synthetic ordinary observation")
	a := NewAlert(ev, label, "fictional observer reporting fixture")
	a.ID = label
	return a
}

func startReportFixture(t *testing.T, dir string, limits observerReportLimits, sink observerReportSink) *observerOutbox {
	t.Helper()
	q, err := newObserverOutbox(dir, limits, sink, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		q.cancel()
		select {
		case <-q.done:
		case <-time.After(time.Second):
			t.Error("observer reporting worker did not exit")
		}
	})
	q.enable()
	return q
}

func TestObserverReportsDoNotDelayOrdinaryInputOrLocalDecision(t *testing.T) {
	b := reportFixtureBus(t)
	scope := t.TempDir()
	release := make(chan struct{})
	attempted := make(chan string, 4)
	var ran atomic.Int32
	var prematurelyStarted atomic.Bool
	var mu sync.Mutex
	var sent []string
	b.observerReports = startReportFixture(t, scope, defaultObserverReportLimits(), func(ctx context.Context, r observerReport) (bool, error) {
		if r.ID == "note-first" && ran.Load() < 1 {
			prematurelyStarted.Store(true)
		}
		attempted <- r.ID
		select {
		case <-release:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		duplicate, err := b.publishObserverReport(ctx, r)
		if err == nil {
			mu.Lock()
			sent = append(sent, r.ID)
			mu.Unlock()
		}
		return duplicate, err
	})
	p := NewAlertPipeline(zerolog.Nop(), 10)
	p.afterLocal = b.reportPipelineAlert
	p.AddHandler(func(alert *Alert) { ran.Add(1) })
	if err := b.SubscribeToAllEvents(func(event *SecurityEvent) {
		p.Process(reportFixtureAlert(event.Summary))
	}); err != nil {
		t.Fatal(err)
	}
	send := func(label string) {
		t.Helper()
		if err := b.PublishEvent(NewSecurityEvent("fixture", "ordinary_note", SeverityInfo, label)); err != nil {
			t.Fatal(err)
		}
	}
	send("note-first")
	select {
	case label := <-attempted:
		if label != "note-first" {
			t.Fatalf("first reporting attempt = %q", label)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("observer publisher did not attempt first record")
	}
	send("note-second")
	waitForSidecar(t, func() bool {
		consumer, err := b.js.ConsumerInfo("SECURITY_EVENTS", "1sec-engine-events")
		return ran.Load() == 2 && err == nil && consumer.AckFloor.Stream == 2
	})
	before, err := b.js.StreamInfo(alertStreamName)
	if err != nil || before.State.Msgs != 0 || prematurelyStarted.Load() || p.Count() != 2 {
		t.Fatalf("local decision/input storage accounting depends on reporting: %+v %v", before, err)
	}
	if metrics := b.GetMetrics(); metrics["observer_reports_pending"] != 2 || metrics["observer_reports_durable"] != 2 || metrics["observer_reports_confirmed"] != 0 {
		t.Fatalf("bounded local reporting admission must not claim a broker receipt: %+v", metrics)
	}
	close(release)
	waitForSidecar(t, func() bool { return b.GetMetrics()["observer_reports_pending"] == 0 })
	mu.Lock()
	got := append([]string(nil), sent...)
	mu.Unlock()
	if !reflect.DeepEqual(got, []string{"note-first", "note-second"}) || ran.Load() != 2 {
		t.Fatalf("report delivery order (and local handler count) = %v, %d", got, ran.Load())
	}
}

func TestObserverReportsRestartAfterAmbiguousReceiptWithoutLocalReplay(t *testing.T) {
	b := reportFixtureBus(t)
	scope := t.TempDir()
	stored := make(chan struct{})
	var first atomic.Bool
	q := startReportFixture(t, scope, defaultObserverReportLimits(), func(ctx context.Context, r observerReport) (bool, error) {
		if first.CompareAndSwap(false, true) {
			if _, err := b.publishObserverReport(ctx, r); err != nil {
				return false, err
			}
			close(stored)
		}
		// The originator did not see the already-stored acknowledgement.
		<-ctx.Done()
		return false, ctx.Err()
	})
	b.observerReports = q
	p := NewAlertPipeline(zerolog.Nop(), 10)
	p.afterLocal = b.reportPipelineAlert
	localRuns := 0
	p.AddHandler(func(*Alert) { localRuns++ })
	p.Process(reportFixtureAlert("ordinary-retry"))
	select {
	case <-stored:
	case <-time.After(20 * time.Second):
		t.Fatal("first reporting attempt did not reach the broker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := q.drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("incomplete broker drain = %v", err)
	}
	select {
	case <-q.done:
	case <-time.After(time.Second):
		t.Fatal("publisher did not release its directory after cancellation")
	}

	reopened := startReportFixture(t, scope, defaultObserverReportLimits(), b.publishObserverReport)
	waitForSidecar(t, func() bool { return reopened.stats().pending == 0 })
	if stats := reopened.stats(); stats.recovered != 1 || stats.duplicates != 1 || stats.confirmed != 1 || localRuns != 1 {
		t.Fatalf("expected one recovered receipt, no repeated local decision: %+v, local=%d", stats, localRuns)
	}
	info, err := b.js.StreamInfo(alertStreamName)
	if err != nil || info.State.Msgs != 1 {
		t.Fatalf("expected a single observer record during broker's duplicate window: %+v %v", info, err)
	}
	msg, err := b.js.GetMsg(alertStreamName, info.State.FirstSeq, nats.Context(context.Background()))
	if err != nil || msg.Header.Get(nats.MsgIdHdr) != "1sec-observer-alert:ordinary-retry" {
		t.Fatalf("unstable persisted observer identity: %+v %v", msg, err)
	}
}

func TestObserverReportsBoundedAndCannotStoreDetectorInput(t *testing.T) {
	b := reportFixtureBus(t)
	dir := t.TempDir()
	limits := defaultObserverReportLimits()
	limits.records = 1
	q := startReportFixture(t, dir, limits, func(ctx context.Context, _ observerReport) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	})
	b.observerReports = q
	p := NewAlertPipeline(zerolog.Nop(), 10)
	p.afterLocal = b.reportPipelineAlert
	p.Process(reportFixtureAlert("note-first"))
	p.Process(reportFixtureAlert("note-overflow"))
	if p.Count() != 2 {
		t.Fatal("reporting capacity changed local processing")
	}
	if err := q.offer(observerReport{Kind: "event", ID: "ordinary-note", Module: "fixture", Suffix: "ordinary_note", Data: []byte(`{}`)}); err == nil {
		t.Fatal("observer spool accepted a detector input")
	}
	if _, err := newObserverOutbox(dir, limits, b.publishObserverReport, zerolog.Nop()); err == nil {
		t.Fatal("two writers were allowed on the same private spool")
	}
	if stats := q.stats(); stats.pending != 1 || stats.rejected != 2 || stats.pendingBytes <= 0 || stats.pendingBytes > limits.bytes {
		t.Fatalf("expected bounded persisted backlog and named rejection: %+v", stats)
	}
	info, err := b.js.StreamInfo("SECURITY_EVENTS")
	if err != nil || info.State.Msgs != 0 {
		t.Fatalf("observer reporting touched the detector input stream: %+v %v", info, err)
	}
}

func TestObserverReportsProductionLifecycleAndResponseRecord(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus.Port = -1
	cfg.Bus.DataDir = t.TempDir()
	cfg.RustEngine.Enabled = false
	cfg.Alerts.EnableConsole = false
	cfg.Alerts.WebhookURLs = nil
	cfg.Enforcement = nil
	cfg.Cloud.Enabled = false
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Shutdown() })
	b := engine.Bus
	p := engine.Pipeline
	ordinary := reportFixtureAlert("local-report")
	p.Process(ordinary)
	response := NewResponseEngine(zerolog.Nop(), b, p, cfg, nil)
	defer response.Stop()
	// Recording this completed synthetic dry-run has no actuator or provider.
	response.recordAction(ordinary, ResponseRule{Action: ActionLog}, "", ActionStatusDryRun, "ordinary diagnostic record", 0, nil)
	waitForSidecar(t, func() bool {
		m := b.GetMetrics()
		return m["observer_reports_confirmed"] == 2 && m["observer_reports_pending"] == 0
	})
	for stream, subject := range map[string]string{
		alertStreamName:      "sec.alerts.fixture.INFO",
		"SECURITY_RESPONSES": "sec.responses.fixture.log_only",
	} {
		info, err := b.js.StreamInfo(stream)
		if err != nil || info.State.Msgs != 1 {
			t.Fatalf("expected exactly one record in %s: %+v, %v", stream, info, err)
		}
		msg, err := b.js.GetMsg(stream, info.State.FirstSeq)
		if err != nil || msg.Subject != subject {
			t.Fatalf("unexpected original observer destination: %+v, %v", msg, err)
		}
	}
	info, err := b.js.StreamInfo("SECURITY_EVENTS")
	if err != nil || info.State.Msgs != 0 || len(response.GetRecords(10, "")) != 1 || p.Count() != 1 {
		t.Fatalf("observer transport changed normal local state or the detector stream: %+v, %v", info, err)
	}
}

func TestObserverReportsByteLimitLeavesNoPartialRecord(t *testing.T) {
	limits := observerReportLimits{records: 10, bytes: 220}
	dir := t.TempDir()
	q := startReportFixture(t, dir, limits, func(ctx context.Context, _ observerReport) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	})
	if err := q.offer(observerReport{Kind: "alert", ID: "small", Module: "fixture", Suffix: "INFO", Data: []byte(`{"note":"ordinary"}`)}); err != nil {
		t.Fatal(err)
	}
	large := []byte(`{"note":"` + string(make([]byte, 512)) + `"}`)
	for i, b := range large {
		if b == 0 {
			large[i] = 'a'
		}
	}
	if err := q.offer(observerReport{Kind: "alert", ID: "larger", Module: "fixture", Suffix: "INFO", Data: large}); err == nil {
		t.Fatal("test report exceeded byte capacity but was accepted")
	}
	if stats := q.stats(); stats.durable != 1 || stats.pending != 1 || stats.rejected != 1 {
		t.Fatalf("oversized report changed the accepted queue: %+v", stats)
	}
}

func TestObserverReportsCancelKeepsOwnerThroughAdmittedWrite(t *testing.T) {
	dir := t.TempDir()
	limits := defaultObserverReportLimits()
	sink := func(context.Context, observerReport) (bool, error) {
		t.Error("a paused observer queue should not publish")
		return false, nil
	}
	q, err := newObserverOutbox(dir, limits, sink, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	// The worker is waiting for activation. The mutex is the same boundary
	// held while a caller makes a local file visible and durable.
	q.mu.Lock()
	q.cancel()
	defer func() {
		q.mu.Unlock()
		select {
		case <-q.done:
		case <-time.After(time.Second):
			t.Error("observer owner did not close after the admitted writer left")
		}
	}()
	select {
	case <-q.done:
		t.Fatal("queue released exclusive ownership during an admitted write")
	case <-time.After(100 * time.Millisecond):
	}
	if next, err := newObserverOutbox(dir, limits, sink, zerolog.Nop()); err == nil {
		next.cancel()
		t.Fatal("observer successor raced an earlier writer's file commit")
	}
}
