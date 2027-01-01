package iot

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var plantSettings = map[string]any{"device_list": true, "learn_contacts_days": 7,
	"zones":         map[string]any{"ot": []any{"10.20.0.0/16"}, "office": []any{"10.1.0.0/16"}, "engineering": []any{"10.20.9.0/24"}},
	"allowed_flows": []any{map[string]any{"from": "10.1.0.50", "to": "ot", "ports": []any{502}}}}

func modbus(from, to string, code int) *core.SecurityEvent {
	return event("protocol_message", from, to, "protocol", "modbus", "function_code", code, "dest_port", 502)
}

func flow(from, to string, port int) *core.SecurityEvent {
	return event("network_connection", from, to, "protocol", "tcp", "dest_port", port, "state", "SF", "bytes_in", 100)
}

// learned gives a module that has watched an ordinary week.
func learned(t *testing.T) (*Shield, *capturingPipeline, time.Time) {
	s, cp := startIn(t, t.TempDir(), plantSettings)
	start := time.Now()
	for day := range 7 {
		s.at(start.Add(time.Duration(day) * 24 * time.Hour))
		send(t, s, modbus("10.20.0.2", "10.20.0.10", 3), modbus("10.20.0.2", "10.20.0.10", 16), flow("10.20.0.2", "10.20.0.10", 502), // the control room
			modbus("10.20.0.3", "10.20.0.10", 3), flow("10.20.0.3", "10.20.0.10", 502)) // the historian only reads
	}
	if got := cp.ofType("ot_new_contact"); len(got) != 0 {
		t.Fatalf("learning must be quiet: %v", cp.alertTitles())
	}
	now := start.Add(8 * 24 * time.Hour)
	s.at(now)
	return s, cp, now
}

func TestNewContactsAfterLearning(t *testing.T) {
	for name, c := range map[string]struct {
		events []*core.SecurityEvent
		want   string // the severities of the alerts
	}{
		// Attacks.
		"office computer writes":         {[]*core.SecurityEvent{modbus("10.1.0.7", "10.20.0.10", 16)}, ""}, // it is called an order from outside
		"office computer connects":       {[]*core.SecurityEvent{flow("10.1.0.7", "10.20.0.10", 502)}, "MEDIUM"},
		"connects, then writes":          {[]*core.SecurityEvent{flow("10.1.0.7", "10.20.0.10", 502), modbus("10.1.0.7", "10.20.0.10", 3), modbus("10.1.0.7", "10.20.0.10", 6), modbus("10.1.0.7", "10.20.0.10", 6)}, "MEDIUM"},
		"new device in the plant":        {[]*core.SecurityEvent{modbus("10.20.0.66", "10.20.0.10", 3)}, "LOW"},
		"new device in the plant writes": {[]*core.SecurityEvent{modbus("10.20.0.66", "10.20.0.10", 5)}, "HIGH"},
		"the historian writes":           {[]*core.SecurityEvent{modbus("10.20.0.3", "10.20.0.10", 6), modbus("10.20.0.3", "10.20.0.10", 6)}, "MEDIUM"},
		"program load by words":          {[]*core.SecurityEvent{event("ot_command", "10.20.0.66", "10.20.0.10", "protocol", "s7comm", "command", "Request download", "dest_port", 102)}, "HIGH"},
		"write hidden in a read name":    {[]*core.SecurityEvent{event("ot_command", "10.20.0.66", "10.20.0.10", "protocol", "cip", "command", "Read/Write Tag", "dest_port", 44818)}, "HIGH"},
		"from the internet":              {[]*core.SecurityEvent{modbus("203.0.113.9", "10.20.0.10", 16)}, ""},
		"allowed address, other port":    {[]*core.SecurityEvent{flow("10.1.0.50", "10.20.0.10", 102)}, "MEDIUM"},
		// Ordinary.
		"control room reads":         {[]*core.SecurityEvent{modbus("10.20.0.2", "10.20.0.10", 3)}, ""},
		"control room writes":        {[]*core.SecurityEvent{modbus("10.20.0.2", "10.20.0.10", 16)}, ""},
		"control room, another code": {[]*core.SecurityEvent{modbus("10.20.0.2", "10.20.0.10", 6)}, ""},
		"historian reads":            {[]*core.SecurityEvent{modbus("10.20.0.3", "10.20.0.10", 4)}, ""},
		"historian connects":         {[]*core.SecurityEvent{flow("10.20.0.3", "10.20.0.10", 502)}, ""},
		"allowed flow":               {[]*core.SecurityEvent{flow("10.1.0.50", "10.20.0.10", 502), modbus("10.1.0.50", "10.20.0.10", 16)}, ""},
		"a knock without an answer":  {[]*core.SecurityEvent{event("network_connection", "10.1.0.7", "10.20.0.10", "dest_port", 502, "state", "S0")}, ""},
		"office to office":           {[]*core.SecurityEvent{flow("10.1.0.7", "10.1.0.8", 445)}, ""},
		"the controller answers":     {[]*core.SecurityEvent{flow("10.20.0.10", "10.1.0.8", 443)}, ""},
		"a new controller":           {[]*core.SecurityEvent{modbus("10.20.0.2", "10.20.0.11", 3)}, ""}, // it has a learning time of its own
		"ssh on a plant-like port":   {[]*core.SecurityEvent{event("network_connection", "10.1.0.7", "10.1.0.8", "dest_port", 20000, "state", "SF", "application", "ssh")}, ""},
	} {
		s, cp, _ := learned(t)
		send(t, s, c.events...)
		var got []string
		for _, a := range cp.ofType("ot_new_contact") {
			if strings.HasPrefix(a.Description, "10.1.") && !strings.HasPrefix(a.Description[strings.IndexByte(a.Description, ' '):], " from the zone office and ") {
				t.Errorf("the zone is missing: %s", a.Description)
			}
			got = append(got, a.Severity.String())
			if !a.ObservationOnly {
				t.Errorf("%s: a contact must never be blocked by itself", name)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		last := c.events[len(c.events)-1]
		if outside := len(cp.ofType("ot_command_outside")) == 1; outside != (last.Type == "protocol_message" && !strings.HasPrefix(last.SourceIP, "10.20.") && last.SourceIP != "10.1.0.50") {
			t.Errorf("%s: %q", name, cp.alertTitles())
		}
	}
}

// A plain write gives one alert, not one for the write and one for the partner,
// and none at all when the partner was learned.
func TestLearnedWriteIsQuiet(t *testing.T) {
	s, cp, _ := learned(t)
	before := len(cp.ofType("modbus_write_command"))
	send(t, s, modbus("10.20.0.2", "10.20.0.10", 16), modbus("10.20.0.2", "10.20.0.10", 5), modbus("10.1.0.7", "10.20.0.10", 16))
	if got := cp.ofType("modbus_write_command"); len(got) != before || before > 1 {
		t.Errorf("%d write alerts, %d while learning", len(got), before)
	}
	for _, a := range cp.ofType("modbus_write_command") {
		if a.Severity > core.SeverityLow {
			t.Error("a write in the learning time is only worth a note")
		}
	}
	// A restart of a controller stays critical, whoever sends it.
	send(t, s, event("protocol_message", "10.20.0.2", "10.20.0.10", "protocol", "dnp3", "function_code", 13))
	if got := cp.ofType("dnp3_control_command"); len(got) != 1 || got[0].Severity != core.SeverityCritical {
		t.Errorf("restart: %v", cp.alertTitles())
	}
}

func TestAcceptAndForgetContacts(t *testing.T) {
	s, cp, now := learned(t)
	count := func() int { return len(cp.ofType("ot_new_contact")) }
	send(t, s, modbus("10.20.0.66", "10.20.0.10", 16), modbus("10.20.0.66", "10.20.0.10", 16))
	if count() != 1 || s.DeviceListStatus().NewContacts != 1 {
		t.Fatalf("%d alerts, %+v", count(), s.DeviceListStatus())
	}
	s.at(now.Add(25 * time.Hour))
	send(t, s, modbus("10.20.0.66", "10.20.0.10", 16))
	if count() != 2 {
		t.Fatal("a stranger that still writes is reported each day")
	}
	if n, err := s.AcceptContact("10.20.0.10", "10.20.0.66"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	s.at(now.Add(50 * time.Hour))
	send(t, s, modbus("10.20.0.66", "10.20.0.10", 16), modbus("10.20.0.66", "10.20.0.10", 6))
	if count() != 2 || s.DeviceListStatus().NewContacts != 0 {
		t.Fatal("an accepted contact is normal")
	}
	view, err := s.Devices("10.20.0.10", 0)
	if err != nil || len(view.Devices) != 1 || len(view.Devices[0].Talks) != 3 || view.Devices[0].Zone != "ot" {
		t.Fatalf("%+v %v", view, err)
	}
	if n, err := s.ForgetContact("10.20.0.10", "10.20.0.66"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	send(t, s, modbus("10.20.0.66", "10.20.0.10", 16))
	if count() != 3 {
		t.Fatal("a forgotten contact is new again")
	}
	for _, c := range [][2]string{{"10.20.0.99", ""}, {"10.20.0.10", "somebody"}} {
		if _, err := s.AcceptContact(c[0], c[1]); err == nil {
			t.Errorf("%v must fail", c)
		}
	}
	if n, err := s.ForgetContact("10.20.0.10", ""); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := s.Devices("10.20.0.10", 0); err != ErrDeviceUnknown {
		t.Fatal(err)
	}
}

func TestContactsSurviveARestart(t *testing.T) {
	folder := t.TempDir()
	s, _ := startIn(t, folder, plantSettings)
	start := time.Now()
	s.at(start.Add(-8 * 24 * time.Hour))
	send(t, s, modbus("10.20.0.2", "10.20.0.10", 16))
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s, cp := startIn(t, folder, plantSettings)
	send(t, s, modbus("10.20.0.2", "10.20.0.10", 16))
	if got := cp.ofType("ot_new_contact"); len(got) != 0 {
		t.Fatal("learned before the restart")
	}
	send(t, s, modbus("10.20.0.66", "10.20.0.10", 16))
	if got := cp.ofType("ot_new_contact"); len(got) != 1 {
		t.Fatal("the learning time must not begin again")
	}
}

// A list that somebody fills must not make a stranger silent, and a stranger
// that stays must not give an alert for each message.
func TestContactsAreBounded(t *testing.T) {
	s, cp, now := learned(t)
	for i := range maxTalks + 500 {
		send(t, s, flow(fmt.Sprintf("10.1.%d.%d", 1+i>>8, i&255), "10.20.0.10", 502))
	}
	st := s.DeviceListStatus()
	if view, _ := s.Devices("10.20.0.10", 0); len(view.Devices[0].Talks) != maxTalks || st.ContactsLost != 502 {
		t.Fatalf("%d kept, %+v", len(view.Devices[0].Talks), st)
	}
	if n := len(cp.ofType("ot_new_contact")); n < spareTalks || n > spareTalks+2 {
		t.Fatalf("%d alerts for %d strangers; the others belong in one sum", n, maxTalks+500)
	}
	s.tellSums()
	if got := says(cp, "ot_new_contact"); !strings.Contains(got[len(got)-1], fmt.Sprintf("%d more contacts", maxTalks+500-spareTalks-1)) {
		t.Fatal(got[len(got)-1])
	}
	for name, c := range map[string]struct {
		e      func() *core.SecurityEvent
		alerts int // within two days
	}{
		"writes": {func() *core.SecurityEvent { return modbus("10.20.9.9", "10.20.0.10", 16) }, 2},
		"reads":  {func() *core.SecurityEvent { return modbus("10.20.0.66", "10.20.0.10", 3) }, 1},
	} {
		before := len(cp.ofType("ot_new_contact"))
		for hour := range 47 {
			s.at(now.Add(time.Duration(hour) * time.Hour))
			send(t, s, c.e())
			s.tellSums()
		}
		if n := len(cp.ofType("ot_new_contact")) - before; n != c.alerts {
			t.Errorf("a stranger that %s gives %d alerts, want %d", name, n, c.alerts)
		}
		if n, err := s.AcceptContact("10.20.0.10", c.e().SourceIP); n != 1 || err != nil {
			t.Errorf("accept: %d %v", n, err)
		}
		before = cp.count()
		if send(t, s, c.e()); cp.count() != before {
			t.Errorf("after accept: %v", cp.alertTitles()[before:])
		}
	}
	// What was learned is still there.
	before := cp.count()
	if send(t, s, modbus("10.20.0.2", "10.20.0.10", 16)); cp.count() != before {
		t.Error("the control room was forgotten")
	}
}

// Nobody accepted anything that could leave: all are known. Then a stranger has
// no place in the list and is still told once.
func TestStrangerWithoutRoom(t *testing.T) {
	s, cp, now := learned(t)
	for i := range maxTalks {
		send(t, s, flow(fmt.Sprintf("10.1.%d.%d", 1+i>>8, i&255), "10.20.0.10", 502))
	}
	if _, err := s.AcceptContact("10.20.0.10", ""); err != nil {
		t.Fatal(err)
	}
	s.tellSums()
	before := len(cp.ofType("ot_new_contact"))
	for hour := range 48 {
		s.at(now.Add(time.Duration(hour) * time.Hour))
		send(t, s, modbus("10.20.0.66", "10.20.0.10", 3))
		s.tellSums()
	}
	if got := says(cp, "ot_new_contact")[before:]; len(got) != 1 || !strings.Contains(got[0], "10.20.0.66") {
		t.Fatalf("%q", got)
	}
}

// Windows RPC and OPC Classic pick a new high port for each connection.
func TestHighPortsAreOne(t *testing.T) {
	s, cp, _ := learned(t)
	for i := range 400 {
		send(t, s, flow("10.20.0.2", "10.20.0.10", DynamicPorts+i))
	}
	s.tellSums()
	view, _ := s.Devices("10.20.0.10", 0)
	if got := says(cp, "ot_new_contact"); len(got) != 1 || len(view.Devices[0].Talks) != 3 {
		t.Fatalf("%d contacts, %q", len(view.Devices[0].Talks), got)
	}
	if n, err := s.AcceptContact("10.20.0.10", "10.20.0.2"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	send(t, s, flow("10.20.0.2", "10.20.0.10", 65000))
	if got := says(cp, "ot_new_contact"); len(got) != 1 {
		t.Fatalf("accepted for all high ports: %q", got)
	}
	// A stranger on a high port is still a stranger, and so is a port below.
	send(t, s, flow("10.20.0.66", "10.20.0.10", 65000), flow("10.20.0.2", "10.20.0.10", DynamicPorts-1))
	if got := says(cp, "ot_new_contact"); len(got) != 3 {
		t.Fatalf("%q", got)
	}
	// A known partner that tries every port is one sum, not a thousand alerts.
	for port := range 1000 {
		send(t, s, flow("10.20.0.2", "10.20.0.10", 1000+port))
	}
	if got := says(cp, "ot_new_contact"); len(got) > 3+2*spareTalks {
		t.Fatalf("%d alerts", len(got))
	}
}

func TestZonesByAddress(t *testing.T) {
	settings := map[string]any{
		"zones": map[string]any{"ot": []any{"10.20.0.0/16"}, "office": []any{"10.1.0.0/16"}, "iot": []any{"10.20.5.0/24", "fd00:5::/64"}, "guest": []any{"192.168.7.0/24"}, "vault": []any{"10.3.0.0/24"}},
		"allowed_flows": []any{map[string]any{"from": "iot", "to": "10.1.0.53", "ports": []any{53}},
			map[string]any{"from": "10.1.0.9", "to": "vault"}},
		"forbidden_flows": []any{map[string]any{"from": "office", "to": "vault"}},
	}
	for name, c := range map[string]struct {
		e    *core.SecurityEvent
		want string
	}{
		"camera to controller":        {flow("10.20.5.9", "10.20.0.10", 502), "MEDIUM"}, // the longest range wins
		"ipv6 camera to office":       {flow("fd00:5::9", "10.1.0.8", 445), "MEDIUM"},
		"guest to controller":         {flow("192.168.7.3", "10.20.0.10", 80), "MEDIUM"},
		"controller to office":        {flow("10.20.0.10", "10.1.0.8", 445), "MEDIUM"},
		"guest knocks":                {event("network_connection", "192.168.7.3", "10.20.0.10", "dest_port", 80, "state", "S0"), "LOW"},
		"own rule":                    {flow("10.1.0.8", "10.3.0.1", 22), "HIGH"},
		"own rule, network_flow":      {event("network_flow", "10.1.0.8", "10.3.0.1", "dest_port", 22), "HIGH"},
		"named in the event":          {event("network_flow", "10.99.0.1", "10.99.0.2", "src_zone", "internet", "dst_zone", "ot"), "CRITICAL"},
		"exception of the own rule":   {flow("10.1.0.9", "10.3.0.1", 22), ""},
		"camera asks the name server": {flow("10.20.5.9", "10.1.0.53", 53), ""},
		"same zone":                   {flow("10.20.0.2", "10.20.0.10", 502), ""},
		"unknown is not the internet": {flow("8.8.8.8", "10.20.0.10", 502), ""},
		"unknown destination":         {flow("10.20.0.10", "1.1.1.1", 443), ""},
		"office to internet":          {flow("10.1.0.8", "1.1.1.1", 443), ""},
		"office to controller":        {flow("10.1.0.8", "10.20.0.10", 443), ""}, // the learning decides about it
		"office to office":            {flow("10.1.0.8", "10.1.0.9", 445), ""},
		"no address":                  {event("network_connection", "", "10.20.0.10"), ""},
		"broken address":              {event("network_connection", "10.20.5", "10.20.0.10"), ""},
		"controller to controller":    {flow("10.20.0.11", "10.20.0.10", 44818), ""},
	} {
		s, cp := startIn(t, t.TempDir(), settings)
		send(t, s, c.e, c.e)
		if c.want == "CRITICAL" { // an event that names its zones is judged as before, each time
			cp.alerts = cp.alerts[:1]
		}
		got := cp.ofType("segmentation_violation")
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity.String() != c.want) {
			t.Errorf("%s: %v %v, want %q", name, got, cp.alertTitles(), c.want)
		}
		if c.e.Details["zones_by_address"] != nil {
			t.Fatal("other modules share the event, so it must not change")
		}
	}
}

// A plant can have public addresses. What the owner says about them counts, and
// what an event says about itself does not.
func TestPlantWithPublicAddresses(t *testing.T) {
	zones := map[string]any{"zones": map[string]any{"ot": []any{"203.0.113.0/24"}, "office": []any{"198.51.100.0/24"}, "internet": []any{"10.66.0.0/16"}}}
	named := modbus("192.0.2.9", "203.0.113.10", 16)
	named.Details["src_zone"] = "ot"
	for name, c := range map[string]struct {
		e    *core.SecurityEvent
		want string
	}{
		"own control room":            {modbus("203.0.113.2", "203.0.113.10", 16), ""},
		"own office":                  {modbus("198.51.100.2", "203.0.113.10", 16), "HIGH"},
		"the internet":                {modbus("192.0.2.9", "203.0.113.10", 16), "CRITICAL"},
		"calls itself the plant":      {named, "CRITICAL"},
		"the owner calls it internet": {modbus("10.66.0.9", "203.0.113.10", 16), "CRITICAL"},
		"office calls itself the plant": {func() *core.SecurityEvent {
			e := modbus("198.51.100.2", "203.0.113.10", 16)
			e.Details["src_zone"] = "ot"
			return e
		}(), "HIGH"},
		"private and not in any zone":   {modbus("10.9.0.9", "203.0.113.10", 16), ""},
		"own control room only reads":   {modbus("203.0.113.2", "203.0.113.10", 3), ""},
		"the internet only reads, once": {modbus("192.0.2.9", "203.0.113.10", 3), ""},
	} {
		s, cp := startIn(t, t.TempDir(), zones)
		send(t, s, c.e)
		got := ""
		for _, a := range cp.ofType("ot_command_outside") {
			got += a.Severity.String()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for from, want := range map[string]core.Severity{"203.0.113.2": core.SeverityLow, "198.51.100.2": core.SeverityHigh, "192.0.2.9": core.SeverityHigh} {
		s, cp := startIn(t, t.TempDir(), zones)
		for i := range sweepDevices {
			send(t, s, modbus(from, fmt.Sprintf("203.0.113.%d", 20+i), 43))
		}
		if got := cp.ofType("ot_identity_sweep"); len(got) != 1 || got[0].Severity != want {
			t.Errorf("sweep from %s: %v", from, got)
		}
	}
	// Without the setting a public address is the internet, as before.
	s, cp := startIn(t, t.TempDir(), map[string]any{})
	send(t, s, modbus("203.0.113.2", "203.0.113.10", 16))
	if got := cp.ofType("ot_command_outside"); len(got) != 1 || got[0].Severity != core.SeverityCritical {
		t.Error(cp.alertTitles())
	}
}

func TestPlantToTheInternet(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), map[string]any{
		"zones":           map[string]any{"ot": []any{"10.20.0.0/16", "198.51.100.0/24"}},
		"allowed_flows":   []any{map[string]any{"from": "10.20.0.5", "to": "internet", "ports": []any{443}}},
		"forbidden_flows": []any{map[string]any{"from": "ot", "to": "internet"}},
	})
	for i := range 5 { // one program, many servers
		send(t, s, flow("10.20.0.10", fmt.Sprintf("1.1.1.%d", i+1), 443))
	}
	send(t, s, flow("10.20.0.5", "1.1.1.1", 443), flow("10.20.0.10", "198.51.100.4", 502), flow("10.20.0.10", "192.168.1.1", 53), flow("10.1.0.1", "1.1.1.1", 443), flow("10.20.0.10", "224.0.0.1", 5000))
	got := cp.ofType("segmentation_violation")
	if len(got) != 1 || got[0].Severity != core.SeverityHigh || !strings.Contains(got[0].Description, "zone internet") {
		t.Fatalf("%v", cp.alertTitles())
	}
}

func TestOrderOf(t *testing.T) {
	for _, c := range []struct {
		protocol, command string
		code              any
		changes           bool
	}{
		{"modbus", "", 3, false}, {"modbus", "", 16, true}, {"modbus", "", 43, false}, {"dnp3", "", 1, false}, {"dnp3", "", 5, true}, {"dnp3", "", 20, false},
		{"bacnet", "", 15, true}, {"bacnet", "", 12, false}, {"s7comm", "Read Variable", nil, false}, {"s7comm", "Write Variable", nil, true},
		{"s7comm", "PLC Stop", 41, true}, {"cip", "Get Attribute Single", 14, false}, {"cip", "Set Attribute Single", 16, true}, {"opcua", "Browse", nil, false},
		{"iec104", "C_SC_NA_1", nil, true}, {"iec104", "M_ME_NC_1", nil, false}, {"x", "read setpoint", nil, false}, {"x", "get command status", nil, false}, {"x", "", nil, false},
	} {
		e := event("ot_command", "", "", "protocol", c.protocol, "command", c.command)
		if c.code != nil {
			e.Details["function_code"] = c.code
		}
		if code, changes := orderOf(e); changes != c.changes || c.code != nil && code != fmt.Sprint(c.code) {
			t.Errorf("%s %s %v: %q %v", c.protocol, c.command, c.code, code, changes)
		}
	}
}
