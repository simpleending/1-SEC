package core

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
)

// A waiting backlog shares disk flushes. A failed flush acknowledges nothing,
// and one unreadable record does not hold back the others.
func TestArchiveBacklogSharesFlushesWithoutLosingRecords(t *testing.T) {
	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	cfg := DefaultArchiveConfig()
	cfg.Enabled, cfg.Dir = true, t.TempDir()
	a, err := NewArchiver(cfg, bus, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	const total = 300
	var flushes atomic.Int64
	backlog := make(chan struct{})
	a.syncFile = func(f *os.File) error {
		switch flushes.Add(1) {
		case 1:
			<-backlog // let the others queue up behind the first record
		case 2:
			return errors.New("injected flush failure")
		}
		return f.Sync()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		if err := bus.PublishEvent(NewSecurityEvent("test", "auth_failure", SeverityHigh, "record")); err != nil {
			t.Fatal(err)
		}
		if i == total/2 {
			if _, err := bus.js.Publish("sec.events.test.broken", []byte("{not json")); err != nil {
				t.Fatal(err)
			}
		}
	}
	close(backlog)
	waitArchive(t, func() bool { return a.Status()["events_archived"].(int64) == total })
	waitArchive(t, func() bool {
		info, err := bus.js.ConsumerInfo("SECURITY_EVENTS", "1sec-cold-archive-events")
		return err == nil && info.NumAckPending == 0 && info.NumPending == 0
	})
	if n := flushes.Load(); n > total/4 {
		t.Errorf("%d flushes for %d records: the backlog was not grouped", n, total)
	}
	a.closeFile()
}
