package iot

import (
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func plant(protocol string, code int, more ...any) *core.SecurityEvent {
	return event("protocol_message", "10.20.0.66", "10.20.0.10", append([]any{"protocol", protocol, "function_code", code}, more...)...)
}

func TestPlantOrdersByNumber(t *testing.T) {
	for name, c := range map[string]struct {
		e    *core.SecurityEvent
		kind string
		want core.Severity
	}{
		"s7 stop":                {plant("s7comm", 0x29), "s7_control_command", core.SeverityCritical},
		"s7 program load":        {plant("s7comm", 0x1a), "s7_control_command", core.SeverityHigh},
		"s7 start or new block":  {plant("s7", 0x28, "function_name", "PLC Control _INSE"), "s7_control_command", core.SeverityHigh},
		"s7 write":               {plant("s7comm", 5), "s7_control_command", core.SeverityMedium},
		"s7 plus write":          {plant("s7comm-plus", 0x0542), "s7_control_command", core.SeverityMedium},
		"cip device reset":       {plant("cip", 5, "object_class", 1), "cip_control_command", core.SeverityCritical},
		"cip reset of something": {plant("ethernet/ip", 5), "cip_control_command", core.SeverityHigh},
		"cip counter reset":      {plant("cip", 5, "object_class", 0x3d), "cip_control_command", core.SeverityMedium},
		"cip stop":               {plant("cip", 7, "object_class", 0x8e), "cip_control_command", core.SeverityHigh},
		"cip write tag":          {plant("cip", 0x4d), "cip_control_command", core.SeverityMedium},
		"cip new ip address":     {plant("cip", 0x10, "object_class", 0xf5), "cip_control_command", core.SeverityMedium},
		"cip bits of a tag":      {plant("cip", 0x4e), "cip_control_command", core.SeverityMedium},
		"iec 104 switch":         {plant("iec104", 45), "iec104_control_command", core.SeverityHigh},
		"iec 104 with a time":    {plant("iec 60870-5-104", 59, "cause", 6), "iec104_control_command", core.SeverityHigh},
		"iec 104 by type_id":     {event("protocol_message", "10.20.0.66", "10.20.0.10", "protocol", "iec104", "type_id", 50), "iec104_control_command", core.SeverityHigh},
		"iec 104 reset":          {plant("iec104", 105), "iec104_control_command", core.SeverityCritical},
		"iec 104 test bit set":   {plant("iec104", 105, "cause", 0x86), "iec104_control_command", core.SeverityCritical},

		"s7 read":                    {plant("s7comm", 4), "", 0},
		"s7 hello":                   {plant("s7comm", 0xf0), "", 0},
		"s7 backup of the program":   {plant("s7comm", 0x1d), "", 0},
		"s7 stop, the answer":        {plant("s7comm", 0x29, "direction", "response"), "", 0},
		"s7 unknown number":          {plant("s7comm", 0x77), "", 0},
		"s7 plus read":               {plant("s7comm-plus", 0x054c), "", 0},
		"cip read tag":               {plant("cip", 0x4c), "", 0},
		"cip who are you":            {plant("cip", 1, "object_class", 1), "", 0},
		"cip closes its connection":  {plant("cip", 0x4e, "object_class", 6), "", 0},
		"cip sends over a bridge":    {plant("cip", 0x52, "object_class", 6), "", 0},
		"cip opens":                  {plant("cip", 0x54, "object_class", 6), "", 0},
		"cip pccc, read or write":    {plant("cip", 0x4b, "object_class", 0x67), "", 0},
		"iec 104 measured value":     {plant("iec104", 13), "", 0},
		"iec 104 asks for all":       {plant("iec104", 100, "cause", 6), "", 0},
		"iec 104 sets the clock":     {plant("iec104", 103, "cause", 6), "", 0},
		"iec 104 confirms a command": {plant("iec104", 45, "cause", 7), "", 0},
		"iec 104 command is done":    {plant("iec104", 45, "cause", 10), "", 0},
		"no number":                  {event("protocol_message", "10.20.0.66", "10.20.0.10", "protocol", "s7comm", "function_name", "CPU Functions Read SZL"), "", 0},
		"number of another language": {plant("profinet", 0x29), "", 0},
	} {
		s, cp := startIn(t, t.TempDir(), nil)
		send(t, s, c.e, c.e)
		if c.kind == "" {
			if cp.count() != 0 {
				t.Errorf("%s: %v", name, cp.alertTitles())
			}
			continue
		}
		if got := cp.ofType(c.kind); cp.count() != 1 || len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("%s: %v", name, cp.alertTitles())
		}
	}
}

// A program load is three numbers and one thing that happened.
func TestOneDownloadOneAlert(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), nil)
	send(t, s, plant("s7comm", 0xf0), plant("s7comm", 0x1a), plant("s7comm", 0x1b), plant("s7comm", 0x1b), plant("s7comm", 0x1c))
	if cp.count() != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}

func TestPlantOrdersFromAKnownPartner(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), plantSettings)
	start := time.Now()
	station := func(code int) *core.SecurityEvent {
		return event("protocol_message", "10.20.9.5", "10.20.0.10", "protocol", "s7comm", "function_code", code, "dest_port", 102)
	}
	for day := range 7 {
		s.at(start.Add(time.Duration(day) * 24 * time.Hour))
		send(t, s, station(4), station(5))
	}
	s.at(start.Add(8 * 24 * time.Hour))
	before := cp.count()
	send(t, s, station(4), station(5))
	if cp.count() != before {
		t.Fatalf("what was learned is quiet: %v", cp.alertTitles())
	}
	send(t, s, station(0x1a), station(0x1b), station(0x1c)) // the first program load
	got := cp.ofType("s7_control_command")
	if cp.count() != before+1 || got[len(got)-1].Severity != core.SeverityHigh {
		t.Fatalf("%v", cp.alertTitles())
	}
	send(t, s, station(0x29))
	if got = cp.ofType("s7_control_command"); got[len(got)-1].Severity != core.SeverityCritical {
		t.Fatalf("a stop is always news: %v", cp.alertTitles())
	}
	send(t, s, event("protocol_message", "10.20.0.66", "10.20.0.10", "protocol", "s7comm", "function_code", 0x1a, "dest_port", 102))
	if cp.count() != before+3 || len(cp.ofType("ot_new_contact")) != 1 {
		t.Fatalf("a stranger that loads a program is one alert: %v", cp.alertTitles())
	}
}

// What DHCP and ARP say is about laptops and phones too.
func TestDevicesFromSensors(t *testing.T) {
	lease := func(ip, mac, host string) *core.SecurityEvent {
		return event("device_connect", ip, "", "device_id", mac, "mac_address", mac, "hostname", host, "protocol", "dhcp", "reported_by", "zeek")
	}
	s, cp := startIn(t, t.TempDir(), plantSettings)
	start := time.Now()
	s.at(start)
	s.seen.since = start
	send(t, s, lease("10.20.0.10", "00:11:22:33:44:10", "plc-1"))
	s.at(start.Add(48 * time.Hour))
	before := cp.count()
	if before != 1 || cp.last().Severity != core.SeverityLow {
		t.Fatalf("%v", cp.alertTitles())
	}
	// Ordinary: the same again, a new lease, a phone, the same laptop name twice.
	send(t, s, lease("10.20.0.10", "00:11:22:33:44:10", "plc-1"), lease("10.20.0.12", "00:11:22:33:44:10", "plc-1"), lease("10.1.0.9", "7a:11:22:33:44:01", "iPhone"))
	if cp.count() != before {
		t.Fatalf("%v", cp.alertTitles())
	}
	send(t, s, lease("10.1.0.8", "00:11:22:33:44:99", "plc-1")) // an office computer with the name of a controller
	if cp.count() != before+1 || cp.last().Severity != core.SeverityLow {
		t.Fatalf("%v", cp.alertTitles())
	}
	if view, err := s.Devices("plc-1", 0); err != nil || view.Devices[0].MAC != "00:11:22:33:44:10" {
		t.Fatalf("the name must stay with its device: %+v %v", view, err)
	}
	send(t, s, lease("10.20.0.77", "7a:11:22:33:44:77", ""))
	if cp.count() != before+2 || cp.last().Severity != core.SeverityMedium {
		t.Fatalf("a new device in the plant: %v", cp.alertTitles())
	}
	// Somebody takes the address of the controller.
	send(t, s, lease("10.20.0.12", "00:11:22:33:44:99", ""), lease("10.20.0.12", "00:11:22:33:44:10", ""), lease("10.20.0.12", "00:11:22:33:44:99", ""))
	if len(cp.ofType("device_address_twice")) != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}

func TestMakeAndModelFromTheWire(t *testing.T) {
	folder := t.TempDir()
	s, _ := startIn(t, folder, plantSettings)
	said := event("device_connect", "10.20.0.10", "", "device_id", "10.20.0.10", "vendor", "Acme", "model", "1756-L81E/B", "firmware_version", "32.11", "protocol", "enip", "reported_by", "suricata")
	send(t, s, said)
	view, err := s.Devices("10.20.0.10", 0)
	if err != nil || view.Devices[0].Model != "1756-L81E/B" || view.Devices[0].Firmware != "32.11" {
		t.Fatalf("%+v %v", view, err)
	}
	quiet, cp := startIn(t, folder, map[string]any{"device_inventory": saveFile(t, folder, "devices.json", `{"devices":[{"id":"plc-1","ip":"10.20.0.10","firmware_version":"V32.11"}]}`)})
	laptop := event("device_connect", "10.1.0.50", "", "device_id", "a4:11:22:33:44:55", "mac_address", "a4:11:22:33:44:55", "reported_by", "zeek")
	send(t, quiet, said, laptop)
	if cp.count() != 0 {
		t.Fatalf("the same version, and a laptop that the list is not about: %v", cp.alertTitles())
	}
	older := event("device_connect", "10.20.0.10", "", "device_id", "10.20.0.10", "firmware_version", "30.11", "reported_by", "suricata")
	send(t, quiet, older)
	if len(cp.ofType("device_inventory_firmware_difference")) != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}

// A backup of the program, also over the internet, changes nothing.
func TestS7UploadIsNoChange(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), nil)
	for code, name := range map[int]string{0x1d: "Start Upload", 0x1e: "Upload", 0x1f: "End Upload", 0xf0: "Setup Communication"} {
		send(t, s, event("protocol_message", "134.217.61.131", "134.217.61.211", "protocol", "s7comm", "function_code", code, "function_name", name))
	}
	if cp.count() != 0 {
		t.Fatalf("%v", cp.alertTitles())
	}
	send(t, s, event("protocol_message", "134.217.61.131", "134.217.61.211", "protocol", "s7comm", "function_code", 0x28, "function_name", "PLC Control P_PROGRAM"))
	if len(cp.ofType("ot_command_outside")) != 1 || cp.count() != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}

// An ordinary write first must not hide the worse order after it.
func TestCriticalOrderAfterAnOrdinaryOne(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), nil)
	for _, what := range []string{"write_value", "add_nodes", "write_value", "add_nodes"} {
		send(t, s, event("protocol_message", "10.20.0.66", "10.20.0.10", "protocol", "opcua", "payload", what, "reported_by", "zeek"))
	}
	if cp.count() != 2 || cp.last().Severity != core.SeverityCritical {
		t.Fatalf("%v", cp.alertTitles())
	}
}

// Zeek writes one order into two logs: first which switch, then the number.
func TestOneOrderInTwoLogs(t *testing.T) {
	s, cp, _ := learned(t)
	before := cp.count()
	from := func(more ...any) *core.SecurityEvent {
		return event("protocol_message", "10.20.0.66", "10.20.0.10", append([]any{"dest_port", 20000, "protocol", "dnp3", "reported_by", "zeek"}, more...)...)
	}
	send(t, s, from("function_name", "OPERATE", "target", "point 4", "value", "Trip"), from("function_name", "OPERATE", "function_code", 4))
	if cp.count() != before+1 || cp.last().Type != "ot_new_contact" || cp.last().Severity != core.SeverityHigh {
		t.Fatalf("%v", cp.alertTitles())
	}
	s, cp = startIn(t, t.TempDir(), nil)
	send(t, s, from("function_name", "OPERATE", "target", "point 4", "value", "Trip"), from("function_name", "OPERATE", "function_code", 4))
	if cp.count() != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
	s, cp = startIn(t, t.TempDir(), nil)
	both := func(more ...any) *core.SecurityEvent {
		return event("protocol_message", "10.20.0.66", "10.20.0.10", append([]any{"dest_port", 502, "protocol", "modbus", "function_code", 6}, more...)...)
	}
	send(t, s, both(), both("address", 100, "target", "register 100", "value", "9500"))
	if cp.count() != 1 {
		t.Fatalf("%v", cp.alertTitles())
	}
}
