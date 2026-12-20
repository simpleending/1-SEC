package core

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

func ordinaryRustResult(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(RustMatchResult{
		EventID: "ordinary-fixture-record", HighestSeverity: "medium",
		Matches: []RustPatternMatch{{PatternName: "fixture_note", Category: "observation", Severity: "medium"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRustProjectionWithoutStoreRetainsInput(t *testing.T) {
	pipeline := NewAlertPipeline(zerolog.Nop(), 10)
	bridge := NewRustMatchBridge(zerolog.Nop(), pipeline, &EventBus{})
	if result := bridge.handleStoredMatch(ordinaryRustResult(t), 1); result != deliveryRetry {
		t.Fatal("expected retry without a storage receipt")
	}
	if status := bridge.Status(); !status.AlertStoreUnavailable || status.Retries != 1 || pipeline.Count() != 0 {
		t.Fatal("an unavailable broker must be visible without a local delivery claim")
	}
}

func TestRustProjectionWaitsForAlertStoreAndPublishesOnce(t *testing.T) {
	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	pipeline := NewAlertPipeline(zerolog.Nop(), 10)
	bus.observerReports = startReportFixture(t, t.TempDir(), defaultObserverReportLimits(), bus.publishObserverReport)
	pipeline.afterLocal = bus.reportPipelineAlert
	bridge := NewRustMatchBridge(zerolog.Nop(), pipeline, bus)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := bridge.Start(ctx); err != nil {
		t.Fatal(err)
	}
	alerts, err := bus.js.StreamInfo("SECURITY_ALERTS")
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.js.DeleteStream("SECURITY_ALERTS"); err != nil {
		t.Fatal(err)
	}
	result, err := bus.js.Publish("sec.matches.fixture.medium", ordinaryRustResult(t))
	if err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return bridge.Status().Retries > 0 })
	if status := bridge.Status(); !status.AlertStoreUnavailable || status.LastProjectionRetry.IsZero() {
		t.Fatalf("an unavailable alert store must be visible: %+v", status)
	}
	info, err := bus.js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
	if err != nil || info.AckFloor.Stream >= result.Sequence || pipeline.Count() != 0 {
		t.Fatalf("an unstored projection must not be consumed: %+v %v", info, err)
	}
	if _, err := bus.js.AddStream(&alerts.Config); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool {
		consumer, err := bus.js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
		return err == nil && consumer.AckFloor.Stream >= result.Sequence
	})
	if status := bridge.Status(); status.Persisted != 1 || status.LastPersisted.IsZero() || status.AlertStoreUnavailable {
		t.Fatalf("missing confirmed alert projection: %+v", status)
	}
	if pipeline.Count() != 1 || !pipeline.GetAlerts(SeverityInfo, 1)[0].ObservationOnly {
		t.Fatal("the Rust result must remain an observation without independent authority")
	}

	// An ordinary rule alert still takes its normal publication path. Wait
	// for both receipts before reading exact durable record count.
	event := NewSecurityEvent("fixture", "runtime_note", SeverityInfo, "ordinary Go record")
	pipeline.Process(NewAlert(event, "ordinary Go note", "fixture"))
	waitForSidecar(t, func() bool {
		stream, err := bus.js.StreamInfo("SECURITY_ALERTS")
		return err == nil && stream.State.Msgs >= 2
	})
	stream, err := bus.js.StreamInfo("SECURITY_ALERTS")
	if err != nil || stream.State.Msgs != 2 {
		t.Fatalf("expected one marked Rust and one unmarked Go publication: %+v %v", stream, err)
	}
	var outside Alert
	if err := json.Unmarshal([]byte(`{"alertStreamStored":true,"alert_stream_stored":true}`), &outside); err != nil {
		t.Fatal(err)
	}
	if outside.alertStreamStored {
		t.Fatal("external JSON must not set internal durability state")
	}
}

func TestRustProjectionReplayUsesBrokerReceiptAcrossBridgeRestart(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	before, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = before.Close() })
	wire := ordinaryRustResult(t)
	first := NewRustMatchBridge(zerolog.Nop(), NewAlertPipeline(zerolog.Nop(), 10), before)
	const receipt = 42
	if got := first.handleStoredMatch(wire, receipt); got != deliveryAck {
		t.Fatalf("first delivery disposition: %s", got)
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next := NewRustMatchBridge(zerolog.Nop(), NewAlertPipeline(zerolog.Nop(), 10), reopened)
	if got := next.handleStoredMatch(wire, receipt); got != deliveryAck {
		t.Fatalf("replayed delivery disposition: %s", got)
	}
	info, err := reopened.js.StreamInfo("SECURITY_ALERTS")
	if err != nil || info.State.Msgs != 1 || next.Status().Duplicates != 1 || next.Status().RecoveredObservations != 1 || next.pipeline.Count() != 1 {
		t.Fatalf("receipt replay must not create a second durable alert: %+v %v", info, err)
	}
	// A distinct broker delivery can legitimately reuse the producer's id.
	if got := next.handleStoredMatch(wire, receipt+1); got != deliveryAck {
		t.Fatalf("independent delivery disposition: %s", got)
	}
	info, err = reopened.js.StreamInfo("SECURITY_ALERTS")
	if err != nil || info.State.Msgs != 2 {
		t.Fatalf("independent delivery was lost: %+v %v", info, err)
	}
}

type recoveringMatchBus struct {
	nats.JetStreamContext
	available atomic.Bool
}

func (js *recoveringMatchBus) StreamNameBySubject(subject string, opts ...nats.JSOpt) (string, error) {
	if subject == "sec.matches.>" && !js.available.Load() {
		return "", errors.New("temporary local receiver fixture")
	}
	return js.JetStreamContext.StreamNameBySubject(subject, opts...)
}

func TestRustMatchReceiverReattachesAfterStartup(t *testing.T) {
	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	js := &recoveringMatchBus{JetStreamContext: bus.js}
	bus.js = js
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge := NewRustMatchBridge(zerolog.Nop(), NewAlertPipeline(zerolog.Nop(), 10), bus)
	if err := bridge.Start(ctx); err == nil || bridge.Status().State != "unavailable" || bridge.Status().AttachFailures != 1 {
		t.Fatalf("first bind must not report attached: status=%+v err=%v", bridge.Status(), err)
	}

	// Model a previously registered durable consumer with pending ordinary
	// work while its receiver is offline. First-time binding still uses the
	// existing new-records policy, not an implicit replay of historical data.
	if _, err := js.AddConsumer("SECURITY_MATCH_RESULTS", &nats.ConsumerConfig{
		Durable: "1sec-rust-matches", DeliverSubject: nats.NewInbox(),
		DeliverPolicy: nats.DeliverNewPolicy, AckPolicy: nats.AckExplicitPolicy,
		FilterSubject: "sec.matches.>",
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := js.Publish("sec.matches.fixture.medium", ordinaryRustResult(t))
	if err != nil {
		t.Fatal(err)
	}
	js.available.Store(true)
	waitForSidecar(t, func() bool {
		consumer, err := js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
		return err == nil && consumer.AckFloor.Stream >= stored.Sequence &&
			bridge.Status().State == "attached" && bridge.Status().Persisted == 1
	})
	cancel()
	if got := bridge.Status().State; got != "stopped" {
		t.Fatalf("receiver state after cancellation=%s", got)
	}
}

// loseOneProjectionReply models an ordinary lost publisher receipt: the real
// local broker stored the record, but the caller did not receive its reply.
type loseOneProjectionReply struct {
	nats.JetStreamContext
	lostSequence atomic.Uint64
}

func (js *loseOneProjectionReply) Publish(subject string, data []byte, opts ...nats.PubOpt) (*nats.PubAck, error) {
	ack, err := js.JetStreamContext.Publish(subject, data, opts...)
	if err == nil && strings.HasPrefix(subject, "sec.alerts.") && js.lostSequence.CompareAndSwap(0, ack.Sequence) {
		return nil, context.DeadlineExceeded
	}
	return ack, err
}

func TestRustProjectionRecoversLocalObservationAfterLostReply(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
	}{{"same_process", false}, {"restart_before_local_admission", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
			bus, err := NewEventBus(cfg, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			initial := bus
			t.Cleanup(func() { _ = initial.Close() })
			lost := &loseOneProjectionReply{JetStreamContext: initial.js}
			initial.js = lost

			var calls atomic.Int32
			start := func(bus *EventBus) (*RustMatchBridge, context.CancelFunc) {
				pipeline := NewAlertPipeline(zerolog.Nop(), 10)
				// No live handlers: an inert observation of whether the production
				// code would notify any handler, whether local or asynchronous.
				pipeline.AddHandler(func(*Alert) { calls.Add(1) })
				bridge := NewRustMatchBridge(zerolog.Nop(), pipeline, bus)
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				if err := bridge.Start(ctx); err != nil {
					t.Fatal(err)
				}
				return bridge, cancel
			}
			bridge, cancel := start(bus)
			wire := ordinaryRustResult(t)
			match, err := bus.js.Publish("sec.matches.fixture.medium", wire)
			if err != nil {
				t.Fatal(err)
			}
			waitForSidecar(t, func() bool { return bridge.Status().Retries == 1 })
			floor, err := initial.js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
			if err != nil || floor.AckFloor.Stream >= match.Sequence || bridge.pipeline.Count() != 0 || calls.Load() != 0 {
				t.Fatalf("ambiguous first receipt must leave local delivery pending; floor=%+v err=%v", floor, err)
			}
			original, err := initial.js.GetMsg("SECURITY_ALERTS", lost.lostSequence.Load())
			if err != nil {
				t.Fatal(err)
			}
			var display struct {
				ID          string   `json:"id"`
				Module      string   `json:"module"`
				Description string   `json:"description"`
				EventIDs    []string `json:"event_ids"`
			}
			if err := json.Unmarshal(original.Data, &display); err != nil || display.ID == "" {
				t.Fatalf("cannot pin saved projection: %v", err)
			}

			if tc.restart {
				cancel()
				if err := initial.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := NewEventBus(cfg, zerolog.Nop())
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				bus = reopened
				bridge, _ = start(reopened)
			}
			waitForSidecar(t, func() bool {
				consumer, err := bus.js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
				return err == nil && consumer.AckFloor.Stream >= match.Sequence
			})
			items := bridge.pipeline.GetAlerts(SeverityInfo, 10)
			stream, err := bus.js.StreamInfo("SECURITY_ALERTS")
			if err != nil || stream.State.Msgs != 1 || len(items) != 1 || bridge.Status().RecoveredObservations != 1 || calls.Load() != 0 {
				t.Fatalf("expected one durable receipt and local passive row, no handlers: stream=%+v rows=%d calls=%d err=%v",
					stream, len(items), calls.Load(), err)
			}
			restored := items[0]
			if !restored.ObservationOnly || restored.Sensor != nil || restored.sensorAuthority != nil ||
				restored.ID != display.ID || restored.Description != display.Description || restored.Module != display.Module ||
				len(restored.EventIDs) != 1 || len(display.EventIDs) != 1 || restored.EventIDs[0] != display.EventIDs[0] {
				t.Fatal("recovered local view did not match durable identity/display or retained authority")
			}

			// A new independent broker record retains the normal handler path.
			newMatch, err := bus.js.Publish("sec.matches.fixture.medium", wire)
			if err != nil {
				t.Fatal(err)
			}
			waitForSidecar(t, func() bool {
				consumer, err := bus.js.ConsumerInfo("SECURITY_MATCH_RESULTS", "1sec-rust-matches")
				return err == nil && consumer.AckFloor.Stream >= newMatch.Sequence
			})
			if bridge.pipeline.Count() != 2 || calls.Load() != 1 {
				t.Fatalf("fresh delivery must still admit normally: rows=%d calls=%d", bridge.pipeline.Count(), calls.Load())
			}
		})
	}
}
