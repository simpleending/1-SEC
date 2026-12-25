package core

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/rs/zerolog"
)

type lifecycleLogModule struct {
	*mockModule
	log *[]string
}

func (m *lifecycleLogModule) Start(ctx context.Context, bus *EventBus, pipeline *AlertPipeline, cfg *Config) error {
	*m.log = append(*m.log, "start:"+m.name)
	return m.mockModule.Start(ctx, bus, pipeline, cfg)
}
func (m *lifecycleLogModule) Stop() error {
	*m.log = append(*m.log, "stop:"+m.name)
	return m.mockModule.Stop()
}

func TestModuleStartupRollsBackOnlySuccessfulStarts(t *testing.T) {
	r := NewModuleRegistry(zerolog.Nop())
	var calls []string
	disabled := &lifecycleLogModule{newMockModule("disabled"), &calls}
	first := &lifecycleLogModule{newMockModule("first"), &calls}
	second := &lifecycleLogModule{newMockModule("second"), &calls}
	bad := &lifecycleLogModule{newMockModule("unavailable"), &calls}
	after := &lifecycleLogModule{newMockModule("later"), &calls}
	second.stopErr = errors.New("cannot confirm stop")
	bad.startErr = errors.New("optional local file not available")
	for _, m := range []Module{first, disabled, second, bad, after} {
		if err := r.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{Modules: map[string]ModuleConfig{"disabled": {Enabled: false}}}
	err := r.StartAll(context.Background(), nil, nil, cfg)
	if !errors.Is(err, bad.startErr) {
		t.Fatalf("startup error lost: %v", err)
	}
	if n := r.ActiveCount(); n != 0 {
		t.Fatalf("after failed startup, %d modules remain routable", n)
	}
	r.RouteEvent(NewSecurityEvent("example", "note", SeverityInfo, "meeting"), zerolog.Nop())
	for _, m := range []*lifecycleLogModule{first, second, bad, after, disabled} {
		if len(m.eventsHandled) != 0 {
			t.Errorf("routed to %s after failed start", m.Name())
		}
	}
	r.StopAll()
	want := []string{"start:first", "start:second", "start:unavailable", "stop:second", "stop:first"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("lifecycle calls: %v; want %v", calls, want)
	}
}
