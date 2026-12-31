package core

import (
	"testing"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/rs/zerolog"
)

// A tool that reports every connection must not see one of ours for each event.
func TestEngineReachesItsOwnBusWithoutTheNetwork(t *testing.T) {
	bus, err := NewEventBus(&BusConfig{Embedded: true, DataDir: t.TempDir(), Port: -1}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	if err := bus.PublishEvent(NewSecurityEvent("test", "login", SeverityInfo, "")); err != nil {
		t.Fatal(err)
	}
	list, err := bus.ns.Connz(&server.ConnzOptions{})
	if err != nil || len(list.Conns) != 1 {
		t.Fatalf("connections %+v, %v", list, err)
	}
	if c := list.Conns[0]; c.IP == "127.0.0.1" || c.Port != 0 {
		t.Fatalf("the engine uses the network: %s:%d", c.IP, c.Port)
	}
}
