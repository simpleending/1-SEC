package core

import (
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestOnlyOneEngineUsesADataFolder(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	first, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewEventBus(cfg, zerolog.Nop())
	if err == nil {
		_ = second.Close()
		t.Error("two engines share one data folder")
	} else if !strings.Contains(err.Error(), "another 1-SEC is using the data folder") {
		t.Error(err)
	}
	_ = first.Close()
	again, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal("the folder stays closed after the first one ended:", err)
	}
	_ = again.Close()
}
