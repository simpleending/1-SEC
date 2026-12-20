package core

import (
	"context"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestGoEventDrainRetainsNotYetDispatchedRecordAcrossRestart(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	bus, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	started := make(chan string, 2)
	allowFinish := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-allowFinish:
		default:
			close(allowFinish)
		}
	})
	if err := bus.SubscribeToAllEvents(func(event *SecurityEvent) {
		started <- event.ID
		<-allowFinish
	}); err != nil {
		t.Fatal(err)
	}
	first := NewSecurityEvent("fixture", "runtime_note", SeverityInfo, "ordinary record one")
	second := NewSecurityEvent("fixture", "runtime_note", SeverityInfo, "ordinary record two")
	for _, event := range []*SecurityEvent{first, second} {
		if err := bus.PublishEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case id := <-started:
		if id != first.ID {
			t.Fatalf("first callback was %s", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no initial callback")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- bus.drainGoEvents(ctx) }()
	waitForSidecar(t, func() bool {
		bus.goDeliveries.mu.Lock()
		defer bus.goDeliveries.mu.Unlock()
		return bus.goDeliveries.closed
	})
	select {
	case <-drained:
		t.Fatal("drain returned before the accepted callback finished")
	default:
	}
	close(allowFinish)
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-started:
		t.Fatalf("drain dispatched queued record %s", id)
	default:
	}

	waitForSidecar(t, func() bool {
		info, err := bus.js.ConsumerInfo("SECURITY_EVENTS", "1sec-engine-events")
		return err == nil && info.AckFloor.Stream == 1
	})
	if err := bus.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	info, err := restarted.js.ConsumerInfo("SECURITY_EVENTS", "1sec-engine-events")
	if err != nil {
		t.Fatal(err)
	}
	// Normal redelivery honors the original consumer deadline. A short test
	// lease keeps the fixture independent of any NATS SDK default.
	consumerCfg := info.Config
	consumerCfg.AckWait = 100 * time.Millisecond
	if _, err := restarted.js.UpdateConsumer("SECURITY_EVENTS", &consumerCfg); err != nil {
		t.Fatal(err)
	}
	replayed := make(chan string, 1)
	if err := restarted.SubscribeToAllEvents(func(event *SecurityEvent) { replayed <- event.ID }); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-replayed:
		if id != second.ID {
			t.Fatalf("replayed %s instead of the pending record", id)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("pending record did not replay")
	}
}

func TestDeliveryDeadlineRetainsLateCompletion(t *testing.T) {
	var gate deliveryGate
	if !gate.enter() {
		t.Fatal("new intake should accept a callback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := gate.drain(ctx); err == nil {
		t.Fatal("a busy expired drain must report incomplete")
	}
	called := false
	ok, err := gate.settle(func() error { called = true; return nil })
	gate.leave()
	if ok || called || err != nil || gate.enter() {
		t.Fatal("a late completion must stay pending for redelivery")
	}
}
