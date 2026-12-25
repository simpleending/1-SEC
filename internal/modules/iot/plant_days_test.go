package iot

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// What a plant does every day stops being news, and a real change does not.
func TestPlantLearnsItsDays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		loud := map[string]int{}
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
		pipeline.AddHandler(func(a *core.Alert) {
			if a.Severity >= core.SeverityMedium {
				loud[a.Type]++
			}
		})
		s := New()
		if err := s.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		defer s.Stop()
		tell := func(kind string, d map[string]any) {
			e := core.NewSecurityEvent("test", kind, core.SeverityInfo, "x")
			e.SourceIP, e.Details = "10.9.0.5", d
			_ = s.HandleEvent(e)
		}
		oven := func(value int) {
			tell("scada_command", map[string]any{"command": "write setpoint", "target": "oven", "value": fmt.Sprint(value), "operator": "m.ito"})
		}
		heat := 80
		for day := range 40 {
			if day == 10 {
				heat = 190 // a new product
			}
			for range 24 {
				oven(heat)
				tell("protocol_message", map[string]any{"protocol": "modbus", "function_code": 5})
				time.Sleep(time.Hour)
			}
			for i := range 12 { // the valves of one batch
				tell("ot_command", map[string]any{"command": "close", "target": fmt.Sprint("valve ", i), "value": "OFF"})
			}
		}
		if n := loud["ot_out_of_range"]; n == 0 || n > 80 {
			t.Errorf("new product: %d warnings", n)
		}
		if loud["ot_command_burst"] != 1 || loud["modbus_write_command"] != 3 {
			t.Errorf("daily work was reported again and again: %v", loud)
		}
		before := loud["ot_out_of_range"]
		if oven(900); loud["ot_out_of_range"] != before+1 {
			t.Error("a far too hot oven was not reported after the new product")
		}
		for i := range 12 {
			tell("ot_command", map[string]any{"command": "open", "target": fmt.Sprint("breaker ", i), "value": "OPEN"})
		}
		if loud["ot_command_burst"] != 2 {
			t.Error("many breakers at once were not reported")
		}
	})
}
