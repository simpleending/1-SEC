package apifortress

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func sendAll(t *testing.T, settings map[string]any, events ...*core.SecurityEvent) []*core.Alert {
	t.Helper()
	cp := newCapPipeline()
	cfg := core.DefaultConfig()
	if settings != nil {
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	}
	f := New()
	if err := f.Start(t.Context(), nil, cp.AlertPipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Stop() })
	for _, e := range events {
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return cp.GetAlerts(core.SeverityInfo, 10000)
}

func ofType(alerts []*core.Alert, kind string) (out []*core.Alert) {
	for _, a := range alerts {
		if a.Type == kind {
			out = append(out, a)
		}
	}
	return out
}
