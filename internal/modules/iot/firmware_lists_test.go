package iot

import (
	"context"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestFirmwareListsFromSettings(t *testing.T) {
	good, bad, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	start := func(settings map[string]any) (*Shield, *capturingPipeline, error) {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
		s, cp := New(), makeCapturingPipeline()
		return s, cp, s.Start(context.Background(), nil, cp.pipeline, cfg)
	}
	s, cp, err := start(map[string]any{
		"known_firmware":      map[string]any{"Acme:PLC 9": []any{good}},
		"vulnerable_firmware": map[string]any{bad: "withdrawn by the vendor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	report := func(model, hash string) {
		e := core.NewSecurityEvent("test", "firmware_check", core.SeverityInfo, "check")
		e.Details["device_id"], e.Details["vendor"], e.Details["model"], e.Details["firmware_hash"] = "d", "ACME", model, hash
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	report("plc 9", "sha256:"+strings.ToUpper(good))
	report("another model", other)
	if cp.hasAlertType("unknown_firmware") || cp.hasAlertType("vulnerable_firmware") {
		t.Fatal("listed firmware or an unlisted model raised an alert")
	}
	report("plc 9", other)
	report("another model", bad)
	if !cp.hasAlertType("unknown_firmware") || !cp.hasAlertType("vulnerable_firmware") {
		t.Fatal("a list was not used")
	}
	for name, settings := range map[string]map[string]any{
		"short hash": {"known_firmware": map[string]any{"a:b": "123"}},
		"no model":   {"known_firmware": map[string]any{"a": good}},
		"empty":      {"known_firmware": map[string]any{}},
		"no reason":  {"vulnerable_firmware": map[string]any{bad: ""}},
	} {
		if s, _, err := start(settings); err == nil {
			s.Stop()
			t.Errorf("%s was accepted", name)
		}
	}
}
