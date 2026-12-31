package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestOfflineSelfTestOutput(t *testing.T) {
	var out bytes.Buffer
	initial := zerolog.GlobalLevel()
	for round := 0; round < 2; round++ {
		out.Reset()
		if err := cmdSelfTest([]string{"--json"}, &out); err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := json.Unmarshal(out.Bytes(), &object); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"scope": "offline", "modules_started": float64(16), "passed": true}
		if !reflect.DeepEqual(object, want) {
			t.Fatalf("unexpected public output %v", object)
		}
	}
	out.Reset()
	if err := cmdSelfTest(nil, &out); err != nil || !strings.HasPrefix(out.String(), "PASS  ") || !strings.Contains(out.String(), "16 built-in modules") || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("unexpected plain result %q, %v", out.String(), err)
	}
	if err := cmdSelfTest([]string{"--json"}, brokenSelfTestWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if zerolog.GlobalLevel() != initial {
		t.Fatal("logging level changed")
	}
	for _, args := range [][]string{{"--config", "example.yml"}, {"--profile", "example"}, {"--output", "x"}, {"--json", "--json"}, {"input"}, {"--json", "unexpected"}} {
		out.Reset()
		if err := cmdSelfTest(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unexpected arguments accepted %q", args)
		}
	}
}

type brokenSelfTestWriter struct{}

func (brokenSelfTestWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type selfTestFault struct {
	core.Module
	phase            string
	started, stopped bool
}

func (m *selfTestFault) Start(ctx context.Context, b *core.EventBus, p *core.AlertPipeline, c *core.Config) error {
	m.started = true
	if m.phase == "start" {
		return errors.New("internal diagnostic")
	}
	if b != nil || c.TokenVault.Enabled || c.Cloud.Enabled || c.RustEngine.Enabled || c.Enforcement != nil || c.GetModuleSettings("runtime_watcher")["realtime_enabled"] != false || c.GetModuleSettings("runtime_watcher")["process_monitor"] != false {
		return errors.New("unexpected dependency")
	}
	return m.Module.Start(ctx, b, p, c)
}
func (m *selfTestFault) Stop() error {
	m.stopped = true
	err := m.Module.Stop()
	if m.phase == "stop" {
		return errors.New("internal diagnostic")
	}
	return err
}
func (m *selfTestFault) HandleEvent(e *core.SecurityEvent) error {
	if !e.ObservationOnly {
		return errors.New("sample acquired authority")
	}
	switch m.phase {
	case "route":
		return errors.New("internal diagnostic")
	case "panic":
		panic("internal diagnostic")
	}
	return m.Module.HandleEvent(e)
}
func TestOfflineSelfTestFailure(t *testing.T) {
	if result := runSelfTest(nil); result.Passed || result.Failed != "module catalog" {
		t.Fatal(result)
	}
	for _, tc := range []struct{ phase, reason string }{{"catalog", "module catalog"}, {"start", "module startup"}, {"stop", "module shutdown"}, {"route", "local delivery"}, {"panic", "local delivery"}} {
		t.Run(tc.phase, func(t *testing.T) {
			mods := builtinModules()
			first := &selfTestFault{Module: mods[0], phase: tc.phase}
			mods[0] = first
			switch tc.phase {
			case "catalog":
				mods[1] = mods[0]
			case "start":
				first.phase = ""
				mods[1] = &selfTestFault{Module: mods[1], phase: "start"}
			}
			got := runSelfTest(mods)
			if got.Passed || got.Failed != tc.reason {
				t.Fatal(got)
			}
			if first.started != first.stopped || first.started == (tc.phase == "catalog") {
				t.Fatal("lifecycle mismatch")
			}
		})
	}
}
