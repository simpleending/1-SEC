package iot

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestControllersAskedWhoTheyAre(t *testing.T) {
	for _, tc := range []struct {
		name, zone, source, command string
		devices                     int
		want                        core.Severity
		raised                      bool
	}{
		{"office", "corporate", "10.20.9.1", "read_device_identification", 12, core.SeverityHigh, true},
		{"other words", "office_wifi", "10.20.9.2", "List Identity", 10, core.SeverityHigh, true},
		{"inventory tool", "engineering", "10.90.0.9", "read_szl", 12, core.SeverityLow, true},
		{"inventory appliance", "monitoring", "10.90.0.250", "read_device_identification", 12, core.SeverityLow, true},
		{"unnamed in monitoring", "monitoring", "10.90.0.251", "read_device_identification", 12, core.SeverityMedium, true},
		{"no zone", "", "10.20.9.3", "who-is", 10, core.SeverityMedium, true},
		{"a few devices", "corporate", "10.20.9.4", "read_device_identification", 9, 0, false},
		{"ordinary polling", "corporate", "10.20.9.5", "read_holding_registers", 30, 0, false},
	} {
		cp := makeCapturingPipeline()
		s := startedModuleWithPipeline(t, cp)
		for i := range tc.devices {
			for range 2 { // asking one device again does not count
				e := core.NewSecurityEvent("sensor", "protocol_message", core.SeverityInfo, "")
				e.SourceIP, e.DestIP = tc.source, fmt.Sprintf("10.90.1.%d", i)
				e.Details["protocol"], e.Details["command"], e.Details["src_zone"] = "s7comm", tc.command, tc.zone
				if tc.name == "inventory appliance" {
					e.Details["operator"] = "asset-inventory-appliance"
				}
				s.checkIdentitySweep(e)
			}
		}
		alert := cp.alertOfType("ot_identity_sweep")
		if (alert != nil) != tc.raised || alert != nil && alert.Severity != tc.want {
			t.Errorf("%s: %+v", tc.name, alert)
		}
		_ = s.Stop()
	}
}

func TestBareStopToAController(t *testing.T) {
	for _, tc := range []struct {
		protocol, device, target, command string
		want                              bool
	}{
		{"s7comm", "line-4", "", "stop", true},
		{"modbus", "PLC-03", "", "STOP", true},
		{"modbus", "PLC-03", "PLC-03", "halt", true},
		{"opcua", "unit7", "cpu", "stop", true},
		{"modbus", "PLC-03", "pump_1", "stop", false},
		{"modbus", "conveyor-2", "", "stop", false},
		{"s7comm", "PLC-03", "", "stop_conveyor", false},
	} {
		e := core.NewSecurityEvent("sensor", "ot_command", core.SeverityInfo, "")
		e.Details["device_id"] = tc.device
		if got := stopsController(e, tc.protocol, tc.command, tc.target); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

func (cp *capturingPipeline) alertOfType(kind string) *core.Alert {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Type == kind {
			return a
		}
	}
	return nil
}
