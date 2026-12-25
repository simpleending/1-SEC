package core

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// A crash leaves events delivered but not confirmed. The next start must hand
// them out at once, but a second time only after the normal wait.
func TestInterruptedEventsReturnAtOnce(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	const events = 20
	open := func() (*EventBus, chan string) {
		b, err := NewEventBus(cfg, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 4*events)
		if err := b.Subscribe("sec.events.>", archiveEventsConsumer, func(msg *nats.Msg) {
			e, err := UnmarshalSecurityEvent(msg.Data)
			if err != nil {
				t.Error(err)
				return
			}
			got <- e.ID // never confirmed, as in a crash
		}); err != nil {
			_ = b.Close()
			t.Fatal(err)
		}
		return b, got
	}
	collect := func(got chan string, limit time.Duration) map[string]int {
		ids := map[string]int{}
		for end := time.After(limit); len(ids) < events; {
			select {
			case id := <-got:
				ids[id]++
			case <-end:
				return ids
			}
		}
		return ids
	}

	b, got := open()
	for range events {
		if err := b.PublishEvent(NewSecurityEvent("test", "test", SeverityInfo, "in work")); err != nil {
			t.Fatal(err)
		}
	}
	first := collect(got, 20*time.Second)
	_ = b.Close()
	if len(first) != events {
		t.Fatalf("%d of %d delivered", len(first), events)
	}

	b, got = open()
	again := collect(got, busAckWait/4)
	info, err := b.js.ConsumerInfo(eventStreamName, archiveEventsConsumer)
	_ = b.Close()
	for id := range first {
		if again[id] != 1 {
			t.Fatalf("event %s came back %d times", id, again[id])
		}
	}
	if err != nil || info.Config.AckWait != busAckWait {
		t.Fatalf("the delivery setting was not restored: %+v %v", info, err)
	}

	b, got = open()
	defer b.Close()
	if early := collect(got, 2*time.Second); len(early) != 0 {
		t.Fatalf("%d events returned a second time without the normal wait", len(early))
	}
}
