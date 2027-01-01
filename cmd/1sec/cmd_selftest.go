package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/rs/zerolog"
)

// This checks the installed executable with a fixed, in-memory configuration.
// Nothing here uses the operator's config, running service or response engine.
type selfTestResult struct {
	Scope   string `json:"scope"`
	Modules int    `json:"modules_started"`
	Passed  bool   `json:"passed"`
	Failed  string `json:"failed_check,omitempty"`
}

type checkedModule struct {
	core.Module
	stopped bool
}

func (m *checkedModule) Stop() error {
	err := m.Module.Stop()
	m.stopped = err == nil
	return err
}

// A plain synthetic notice checks local routing and alert delivery without
// relying on a detector decision or starting a message broker.
type selfTestReceiver struct {
	pipeline *core.AlertPipeline
}

func (*selfTestReceiver) Name() string         { return "self_test_receiver" }
func (*selfTestReceiver) Description() string  { return "Local self-test receiver" }
func (*selfTestReceiver) EventTypes() []string { return []string{"self_test_notice"} }
func (s *selfTestReceiver) Start(_ context.Context, _ *core.EventBus, p *core.AlertPipeline, _ *core.Config) error {
	s.pipeline = p
	return nil
}
func (s *selfTestReceiver) Stop() error { s.pipeline = nil; return nil }
func (s *selfTestReceiver) HandleEvent(e *core.SecurityEvent) error {
	notice := core.NewDerivedEvent(e, s.Name(), "self_test_received", core.SeverityInfo, "Sample received")
	s.pipeline.Process(core.NewAlert(notice, "Local self-test", "Sample received"))
	return nil
}

func runSelfTest(mods []core.Module) (result selfTestResult) {
	result = selfTestResult{Scope: "offline", Failed: "module catalog"}
	// Stop before startup if the installed catalog has changed. Review the
	// offline requirements of new modules before including them here.
	approved := strings.Fields("network_guardian api_fortress iot_shield injection_shield supply_chain ransomware auth_fortress deepfake_shield identity_monitor llm_firewall ai_containment data_poisoning quantum_crypto runtime_watcher cloud_posture ai_analysis_engine")
	if len(mods) != len(approved) {
		return
	}
	registry := core.NewModuleRegistry(zerolog.Nop())
	var checks []*checkedModule
	for i, m := range mods {
		if m == nil || m.Name() != approved[i] {
			return
		}
		if m.Name() == aiengine.ModuleName {
			m = aiengine.NewCorrelationOnly()
		}
		checked := &checkedModule{Module: m}
		if registry.Register(checked) != nil {
			return
		}
		checks = append(checks, checked)
	}
	receiver := &selfTestReceiver{}
	if registry.Register(receiver) != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{
		"runtime_watcher": {Enabled: true, Settings: map[string]any{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}},
		// An empty list, never the installation's: a canary absent from this
		// config would otherwise be retired and its file deleted.
		"ransomware": {Enabled: true, Settings: map[string]any{"canary_state_file": os.DevNull}},
	}}
	pipe := core.NewAlertPipeline(zerolog.Nop(), 8)
	result.Failed = "module startup"
	if registry.StartAll(ctx, nil, pipe, cfg) != nil || registry.ActiveCount() != len(checks)+1 {
		registry.StopAll()
		return
	}
	result.Modules = len(checks)
	event := core.NewSecurityEvent("self_test", "self_test_notice", core.SeverityInfo, "Local sample")
	event.ObservationOnly = true
	registry.RouteEvent(event, zerolog.Nop())
	registry.StopAll()
	result.Failed = "module shutdown"
	if registry.ActiveCount() != 0 || receiver.pipeline != nil {
		return
	}
	for _, m := range checks {
		if !m.stopped {
			return
		}
	}
	result.Failed = "local delivery"
	metrics := registry.GetMetrics()
	failures, ok := metrics["module_errors"].(map[string]int64)
	if !ok || len(failures) != 0 || metrics["events_routed"] != int64(1) || metrics["routing_skipped"] != int64(0) {
		return
	}
	alerts := pipe.GetAlerts(core.SeverityInfo, 8)
	if len(alerts) != 1 {
		return
	}
	a := alerts[0]
	if a.Module != receiver.Name() || a.Type != "self_test_received" || !a.ObservationOnly || a.Metadata["parent_event_id"] != event.ID {
		return
	}
	result.Failed = ""
	result.Passed = true
	return
}

func cmdSelfTest(args []string, w io.Writer) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "--json" {
		return errors.New("usage: 1sec self-test [--json]")
	}
	// Module startup logs share stdout. Only the standalone command changes the
	// log level, never the running engine. Restore it before returning.
	previous := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.Disabled)
	defer zerolog.SetGlobalLevel(previous)
	result := runSelfTest(builtinModules())
	if len(args) == 1 {
		if err := json.NewEncoder(w).Encode(result); err != nil {
			return err
		}
	} else if result.Passed {
		if _, err := fmt.Fprintf(w, "PASS  1SEC offline self-test\n%d built-in modules started and stopped. One local sample alert arrived.\nLive services, detectors and enforcement were not evaluated.\n", result.Modules); err != nil {
			return err
		}
	}
	if !result.Passed {
		return fmt.Errorf("offline check failed at %s", result.Failed)
	}
	return nil
}
