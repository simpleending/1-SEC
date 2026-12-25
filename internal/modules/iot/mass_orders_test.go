package iot

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

type fields = map[string]any

// orders sends one event after another and returns the loudest severity, or -1.
func orders(t *testing.T, n int, event func(i int) (kind, from, to string, d fields)) (core.Severity, *capturingPipeline) {
	t.Helper()
	cp := makeCapturingPipeline()
	s := startedModuleWithPipeline(t, cp)
	t.Cleanup(func() { _ = s.Stop() })
	for i := range n {
		kind, from, to, d := event(i)
		e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, "")
		e.SourceIP, e.DestIP, e.Details = from, to, d
		_ = s.HandleEvent(e)
	}
	loudest := core.Severity(-1)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Type != "new_device" {
			loudest = max(loudest, a.Severity)
		}
	}
	return loudest, cp
}

func TestSwitchingManyStations(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int
		d    func(i int) (string, fields)
		want bool
	}{
		{"DNP3 trip to many", 8, func(i int) (string, fields) {
			return fmt.Sprintf("10.20.%d.2", i), fields{"protocol": "DNP3", "function_code": 5, "command": "direct operate", "src_zone": "control_center"}
		}, true},
		{"61850 breakers by station name", 6, func(i int) (string, fields) {
			return "10.20.0.9", fields{"protocol": "iec61850", "command": "Oper XCBR1.Pos", "value": false, "substation": fmt.Sprint("north-", i)}
		}, true},
		{"104 type numbers only", 6, func(i int) (string, fields) {
			return fmt.Sprintf("10.30.%d.2", i), fields{"protocol": "IEC 60870-5-104", "type_id": 46}
		}, true},
		{"motors of one site", 6, func(i int) (string, fields) {
			return "10.40.0.5", fields{"protocol": "modbus", "function_code": 5, "command": "start motor", "target": fmt.Sprint("motor ", i), "device_id": "plc-1"}
		}, false},
		{"many breakers in one station", 9, func(i int) (string, fields) {
			return "10.20.0.2", fields{"protocol": "iec104", "command": "C_SC_NA_1 close", "device_id": "rtu-1", "target": fmt.Sprint("breaker ", i)}
		}, false},
		{"reading many stations", 12, func(i int) (string, fields) {
			return fmt.Sprintf("10.20.%d.2", i), fields{"protocol": "iec104", "command": "C_IC_NA_1 general interrogation", "target": "breaker states"}
		}, false},
		{"setpoints to many stations", 12, func(i int) (string, fields) {
			return fmt.Sprintf("10.20.%d.2", i), fields{"protocol": "iec104", "command": "C_SE_NC_1 setpoint", "value": "40"}
		}, false},
	} {
		got, cp := orders(t, c.n, func(i int) (string, string, string, fields) {
			to, d := c.d(i)
			return "ot_command", "10.9.9.9", to, d
		})
		if cp.hasAlertType("ot_mass_switching") != c.want {
			t.Errorf("%s: %v %v", c.name, got, cp.alertTitles())
		}
	}
}

func TestFirmwareErasedOnManyDevices(t *testing.T) {
	got, cp := orders(t, 8, func(i int) (string, string, string, fields) {
		if i >= 6 {
			return "device_activity", fmt.Sprintf("10.50.%d.2", i-6), "", fields{"device_id": fmt.Sprint("meter-", i-6), "status": "unreachable"}
		}
		return "firmware_update", "10.50.200.1", fmt.Sprintf("10.50.%d.2", i), fields{"device_id": fmt.Sprint("meter-", i), "action": "erase_flash", "username": "admin"}
	})
	if got != core.SeverityCritical || !cp.hasAlertType("firmware_mass_erase") || !cp.hasAlertType("firmware_dead_device") {
		t.Errorf("wave: %v %v", got, cp.alertTitles())
	}
	got, _ = orders(t, 1, func(int) (string, string, string, fields) {
		return "firmware_flash", "10.50.200.1", "10.50.1.2", fields{"device_id": "meter-1", "command": "mtd erase firmware"}
	})
	if got < core.SeverityHigh {
		t.Errorf("one device: %v", got)
	}
	got, cp = orders(t, 5, func(i int) (string, string, string, fields) {
		return "firmware_flash", "10.60.0.4", fmt.Sprintf("10.60.1.%d", i), fields{"device_id": fmt.Sprint("relay-", i), "action": "flash_erase", "firmware_version": "7.4.2",
			"operator": "p.lund", "identity_verified": true, "src_zone": "engineering"}
	})
	if got != core.SeverityLow {
		t.Errorf("planned upgrade by a checked engineer: %v %v", got, cp.alertTitles())
	}
	got, cp = orders(t, 5, func(i int) (string, string, string, fields) {
		return "firmware_update", "10.60.0.4", "", fields{"device_id": fmt.Sprint("cam-", i), "action": "flash", "vendor": "Acme"}
	})
	if cp.hasAlertType("firmware_erased") || cp.hasAlertType("firmware_mass_erase") {
		t.Errorf("an ordinary flash: %v %v", got, cp.alertTitles())
	}
}

func TestUncheckedDeviceAsksEveryController(t *testing.T) {
	run := func(verified any, before string) core.Severity {
		got, _ := orders(t, 41, func(i int) (string, string, string, fields) {
			if i == 0 {
				return "device_connect", before, "", fields{"device_id": "x-1", "vendor": "Acme", "identity_verified": verified, "dst_zone": "control"}
			}
			return "protocol_message", "10.70.0.66", fmt.Sprintf("10.70.0.%d", i), fields{"protocol": "enip", "command": "list identity", "device_id": fmt.Sprint("u", i), "src_zone": "control"}
		})
		return got
	}
	if got := run(false, "10.70.0.66"); got < core.SeverityHigh {
		t.Errorf("unchecked newcomer: %v", got)
	}
	if got := run("False", "10.70.0.66"); got < core.SeverityHigh {
		t.Errorf("unchecked newcomer as text: %v", got)
	}
	if got := run(true, "10.70.0.66"); got >= core.SeverityHigh {
		t.Errorf("checked device: %v", got)
	}
	if got := run(false, "10.70.0.7"); got >= core.SeverityHigh {
		t.Errorf("another device was the unchecked one: %v", got)
	}
}

func TestEngineerZoneIsRemembered(t *testing.T) {
	stop := func(from string, verified bool) core.Severity {
		got, _ := orders(t, 2, func(i int) (string, string, string, fields) {
			d := fields{"command": "download_block DB4", "operator": "s.okafor", "identity_verified": verified}
			if i == 0 {
				d = fields{"command": "cpu_stop", "operator": "s.okafor", "identity_verified": verified, "src_zone": from}
			}
			return "plc_command", "10.80.0.10", "10.80.1.4", d
		})
		return got
	}
	if got := stop("engineering", true); got >= core.SeverityMedium {
		t.Errorf("same checked engineer without a zone: %v", got)
	}
	if got := stop("corporate", true); got < core.SeverityHigh {
		t.Errorf("from the office: %v", got)
	}
	if got := stop("engineering", false); got < core.SeverityHigh {
		t.Errorf("identity not checked: %v", got)
	}
}
