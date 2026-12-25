package core

import (
	"testing"

	"github.com/rs/zerolog"
)

// An external NATS server can be down for longer than any fixed number of
// attempts, so the engine must keep trying.
func TestBusReconnectNeverGivesUp(t *testing.T) {
	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	if got := bus.nc.Opts.MaxReconnect; got >= 0 {
		t.Fatalf("reconnect stops after %d attempts", got)
	}
}
