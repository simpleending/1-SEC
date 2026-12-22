package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestRustMatchReceiverRechecksBrokerBindingAfterMaintenance(t *testing.T) {
	const stream, consumer = "SECURITY_MATCH_RESULTS", "1sec-rust-matches"
	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge := NewRustMatchBridge(zerolog.Nop(), NewAlertPipeline(zerolog.Nop(), 10), bus)
	if err := bridge.Start(ctx); err != nil {
		// The first durable write can hit the bounded attachment deadline.
		// Exercise the bridge's single retry loop, never start a second one.
		if !errors.Is(err, context.DeadlineExceeded) || bridge.Status().AttachFailures == 0 {
			t.Fatal(err)
		}
		t.Log("initial attachment timed out, waiting for verified retry")
	}
	until := time.Now().Add(12 * time.Second)
	for {
		if bridge.Status().State == "attached" {
			info, err := bus.js.ConsumerInfo(stream, consumer)
			if err == nil && info.PushBound {
				break
			}
		}
		if time.Now().After(until) {
			t.Fatalf("no verified broker binding after retry: %+v", bridge.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}

	verifiedAt := bridge.Status().LastBindingVerified
	if verifiedAt.IsZero() {
		t.Fatal("attached status needs a real binding observation")
	}
	original, err := bus.js.ConsumerInfo(stream, consumer)
	if err != nil {
		t.Fatal(err)
	}
	// Normal maintenance may retire the configured durable consumer while
	// the NATS connection and local subscription still look alive.
	if err := bus.js.DeleteConsumer(stream, consumer); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return bridge.Status().State == "attachment_unverified" })
	if !bus.IsConnected() {
		t.Fatal("fixture must lose only the consumer, not the broker transport")
	}

	// Restore the same authorized binding. Do not replay unrelated history.
	if _, err := bus.js.AddConsumer(stream, &original.Config); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool {
		status := bridge.Status()
		return status.State == "attached" && status.LastBindingVerified.After(verifiedAt)
	})
	fresh, err := bus.js.Publish("sec.matches.fixture.medium", ordinaryRustResult(t))
	if err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool {
		info, err := bus.js.ConsumerInfo(stream, consumer)
		return err == nil && info.AckFloor.Stream >= fresh.Sequence && bridge.Status().Persisted == 1
	})
}
