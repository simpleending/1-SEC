package main

import (
	"context"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"sync"
	"sync/atomic"
	"testing"
)

// Count calls without replacing any detector implementation.
type countedBuiltin struct {
	core.Module
	calls atomic.Int64
}

func (m *countedBuiltin) HandleEvent(e *core.SecurityEvent) error {
	m.calls.Add(1)
	return m.Module.HandleEvent(e)
}

func offlineBuiltins(t testing.TB, unavailable bool) (*core.ModuleRegistry, []*countedBuiltin, *core.AlertPipeline) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Modules = map[string]core.ModuleConfig{
		"runtime_watcher": {Enabled: true, Settings: map[string]any{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}},
	}
	if unavailable {
		cfg.Modules["ai_analysis_engine"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"openrouter": map[string]any{"confirm_external_advisory": false}}}
	}
	cfg.Cloud.Enabled = false
	cfg.RustEngine.Enabled = false
	cfg.Enforcement = &core.EnforcementConfig{Enabled: false, DryRun: true}
	reg := core.NewModuleRegistry(zerolog.Nop())
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 64)
	var mods []*countedBuiltin
	for _, mod := range builtinModules() {
		m := &countedBuiltin{Module: mod}
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, typ := range m.EventTypes() {
			if typ == "" || seen[typ] {
				t.Fatalf("ambiguous event subscription %q / %q", m.Name(), typ)
			}
			seen[typ] = true
		}
		mods = append(mods, m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); reg.StopAll() })
	if err := reg.StartAll(ctx, nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	if len(mods) != 16 || reg.ActiveCount() != len(mods) {
		t.Fatal("missing builtins", reg.ActiveCount())
	}
	return reg, mods, pipeline
}

func TestOfflineBuiltins(t *testing.T) {
	for _, name := range []string{"no_provider", "no_consent"} {
		t.Run(name, func(t *testing.T) {
			r, mods, pipe := offlineBuiltins(t, name == "no_consent")
			types := []string{"http_request", "device_activity", "build_artifact", "file_created", "login_success", "audio_message", "profile_updated", "llm_input", "agent_action", "dataset_update", "posture_check"}
			var audioEventID string
			var wg sync.WaitGroup
			for _, typ := range types {
				wg.Add(1)
				go func(typ string) {
					defer wg.Done()
					ev := core.NewSecurityEvent("fixture", typ, core.SeverityLow, "routine")
					ev.ObservationOnly = true
					if typ == "audio_message" {
						audioEventID = ev.ID
					}
					ev.Details = map[string]any{"method": "GET", "path": "/catalog", "input": "What time do we open?", "action": "read", "status": 200}
					r.RouteEvent(ev, zerolog.Nop())
					_ = r.GetMetrics()
				}(typ)
			}
			wg.Wait()
			for _, m := range mods {
				expected := int64(0)
				if len(m.EventTypes()) == 0 {
					expected = int64(len(types))
				}
				for _, sub := range m.EventTypes() {
					for _, typ := range types {
						if sub == typ {
							expected++
						}
					}
				}
				t.Logf("%s received %d ordinary callbacks", m.Name(), m.calls.Load())
				if m.calls.Load() != expected {
					t.Fatalf("%s expected %d", m.Name(), expected)
				}
			}
			// Missing audio is intentionally unresolved. The same local decision must
			// survive both advisory settings, stay linked and remain observation-only.
			alerts := pipe.GetAlerts(core.SeverityInfo, 64)
			if len(alerts) != 1 {
				t.Fatalf("expected one unavailable assessment, got %d", len(alerts))
			}
			a := alerts[0]
			if a.Type != "audio_analysis_unavailable" || a.Module != "deepfake_shield" || !a.ObservationOnly || len(a.EventIDs) != 1 || a.EventIDs[0] == audioEventID || a.Metadata["parent_event_id"] != audioEventID {
				t.Fatal("local decision or evidence changed", a.Type, a.Module, a.ObservationOnly, a.EventIDs)
			}
			t.Log("one local observation-only audio assessment unavailable, linked to its event")
			metrics := r.GetMetrics()
			if len(metrics["module_errors"].(map[string]int64)) != 0 || metrics["events_routed"] != int64(len(types)) || pipe.Count() != 1 {
				t.Fatal(metrics, pipe.Count())
			}
			r.StopAll()
			if r.ActiveCount() != 0 {
				t.Fatal("active after stop")
			}
			r.RouteEvent(core.NewSecurityEvent("fixture", "http_request", core.SeverityLow, "after stop"), zerolog.Nop())
			if r.GetMetrics()["routing_skipped"] != int64(1) {
				t.Fatal("inactive registry dispatched events")
			}
		})
	}
}

func BenchmarkOfflineBuiltinDispatch(b *testing.B) {
	r, _, _ := offlineBuiltins(b, false)
	ev := core.NewSecurityEvent("fixture", "maintenance_note", core.SeverityLow, "routine")
	ev.ObservationOnly = true
	log := zerolog.Nop()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.RouteEvent(ev, log)
	}
}
