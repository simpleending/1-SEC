package iot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// startIn starts the module with a data folder, as the engine does.
func startIn(t *testing.T, folder string, settings map[string]any) (*Shield, *capturingPipeline) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = folder
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	s := New()
	if err := s.Start(context.Background(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s, cp
}

func (s *Shield) at(now time.Time) {
	s.seen.mu.Lock()
	s.seen.now = func() time.Time { return now }
	s.seen.mu.Unlock()
}

func event(kind, from, to string, details ...any) *core.SecurityEvent {
	e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, kind)
	e.SourceIP, e.DestIP, e.Source = from, to, "collector:zeek"
	for i := 0; i < len(details); i += 2 {
		e.Details[details[i].(string)] = details[i+1]
	}
	return e
}

func send(t *testing.T, s *Shield, events ...*core.SecurityEvent) {
	t.Helper()
	for _, e := range events {
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
}

func rows(t *testing.T, s *Shield) map[string]DeviceRow {
	t.Helper()
	view, err := s.Devices("", 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]DeviceRow{}
	for _, d := range view.Devices {
		key := d.MAC
		if key == "" && len(d.IPs) > 0 {
			key = d.IPs[0]
		}
		out[key] = d
	}
	return out
}

func TestDeviceListIsTheSameAfterARestart(t *testing.T) {
	folder := t.TempDir()
	on := map[string]any{"device_list": true}
	s, _ := startIn(t, folder, on)
	for i := range 5 {
		send(t, s, event("device_connect", fmt.Sprintf("10.0.0.%d", i+1), "", "device_id", fmt.Sprint("dev-", i), "mac_address", fmt.Sprintf("00:11:22:33:44:%02x", i), "vendor", "Acme"))
	}
	send(t, s, event("network_connection", "10.0.0.1", "10.0.0.9", "dest_port", 502, "state", "SF", "protocol", "tcp", "bytes_in", 20),
		event("firmware_check", "10.0.0.2", "", "device_id", "dev-1", "firmware_version", "2.0", "model", "PLC 9"))
	before, _ := s.Devices("", 0)
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s, cp := startIn(t, folder, on)
	after, err := s.Devices("", 0)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(before.Devices)
	b, _ := json.Marshal(after.Devices)
	if string(a) != string(b) || len(after.Devices) != 6 {
		t.Fatalf("before %s\nafter  %s", a, b)
	}
	send(t, s, event("device_connect", "10.0.0.1", "", "device_id", "dev-0", "mac_address", "00:11:22:33:44:00"))
	if len(cp.ofType("new_device")) != 0 {
		t.Error("a known device must not be new after a restart")
	}
	send(t, s, event("device_connect", "10.0.0.77", "", "device_id", "dev-77", "mac_address", "00:11:22:33:44:77"))
	if len(cp.ofType("new_device")) != 1 {
		t.Error("a new device must be reported")
	}
	got := rows(t, s)
	if d := got["00:11:22:33:44:01"]; d.Firmware != "2.0" || d.Model != "PLC 9" || d.Vendor != "Acme" || !reflect.DeepEqual(d.Sources, []string{"zeek"}) {
		t.Errorf("%+v", d)
	}
	if d := got["10.0.0.9"]; !reflect.DeepEqual(d.Protocols, []string{"modbus"}) {
		t.Errorf("%+v", d)
	}
}

func TestOneDeviceStaysOneDevice(t *testing.T) {
	s, _ := startIn(t, t.TempDir(), map[string]any{"device_list": true})
	// First only its address is known, then the lease names it, then it moves.
	send(t, s, event("network_connection", "10.0.0.5", "10.0.0.6", "state", "SF"),
		event("device_connect", "10.0.0.5", "", "device_id", "02:11:22:33:44:55", "mac_address", "02-11-22-33-44-55"),
		event("device_connect", "10.0.0.8", "", "device_id", "camera", "mac_address", "02:11:22:33:44:55"),
		event("network_connection", "10.0.0.5", "10.0.0.8", "state", "SF"))
	got := rows(t, s)
	d := got["02:11:22:33:44:55"]
	if len(got) != 2 || d.Name != "camera" || !d.PrivateMAC || !reflect.DeepEqual(d.IPs, []string{"10.0.0.8", "10.0.0.5"}) {
		t.Fatalf("%+v", got)
	}
	// Nobody is there, or it is not ours.
	send(t, s, event("network_connection", "10.0.0.5", "10.0.0.99", "state", "S0"),
		event("network_connection", "10.0.0.5", "10.0.0.98", "state", "SF", "bytes_in", 0),
		event("network_connection", "10.0.0.5", "10.0.0.97", "action", "block"),
		event("network_connection", "203.0.113.5", "8.8.8.8", "state", "SF"),
		event("network_connection", "10.0.0.5", "224.0.0.1"), event("network_connection", "0.0.0.0", "255.255.255.255"),
		event("network_connection", "not an address", "127.0.0.1"),
		event("device_connect", "", "", "device_id", ""), event("device_connect", "", "", "mac_address", "ff:ff:ff:ff:ff:ff", "device_id", ""))
	if got := rows(t, s); len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestAddressUsedTwice(t *testing.T) {
	a, b := "00:11:22:33:44:0a", "00:11:22:33:44:0b"
	join := func(ip, mac string) *core.SecurityEvent {
		return event("device_connect", ip, "", "device_id", mac, "mac_address", mac)
	}
	type step struct {
		wait time.Duration
		e    *core.SecurityEvent
	}
	for name, c := range map[string]struct {
		steps []step
		want  string // severity, or "" for no alert
	}{
		"back and forth":    {[]step{{0, join("10.0.0.1", a)}, {time.Second, join("10.0.0.1", b)}, {time.Second, join("10.0.0.1", a)}, {time.Second, join("10.0.0.1", b)}}, "MEDIUM"},
		"a made-up address": {[]step{{0, join("10.0.0.1", a)}, {time.Second, join("10.0.0.1", "02:00:00:00:00:01")}, {time.Second, join("10.0.0.1", a)}}, "MEDIUM"},
		"router pair":       {[]step{{0, join("10.0.0.1", "00:00:5e:00:01:0a")}, {time.Second, join("10.0.0.1", b)}, {time.Second, join("10.0.0.1", "00:00:5e:00:01:0a")}}, "LOW"},
		"new lease":         {[]step{{0, join("10.0.0.1", a)}, {time.Second, join("10.0.0.1", b)}}, ""},
		"lease comes back":  {[]step{{0, join("10.0.0.1", a)}, {time.Hour, join("10.0.0.1", b)}, {24 * time.Hour, join("10.0.0.1", a)}}, ""},
		"two addresses":     {[]step{{0, join("10.0.0.1", a)}, {time.Second, join("10.0.0.2", a)}, {time.Second, join("10.0.0.1", a)}}, ""},
		"swap":              {[]step{{0, join("10.0.0.1", a)}, {0, join("10.0.0.2", b)}, {time.Second, join("10.0.0.2", a)}, {0, join("10.0.0.1", b)}}, ""},
	} {
		s, cp := startIn(t, t.TempDir(), map[string]any{"device_list": true})
		now := time.Now()
		for _, step := range c.steps {
			now = now.Add(step.wait)
			s.at(now)
			send(t, s, step.e)
		}
		alerts := cp.ofType("device_address_twice")
		if c.want == "" && len(alerts) != 0 || c.want != "" && (len(alerts) != 1 || alerts[0].Severity.String() != c.want || !alerts[0].ObservationOnly) {
			t.Errorf("%s: %v", name, alerts)
		}
	}
}

func TestDeviceListLimitsAndAge(t *testing.T) {
	s, _ := startIn(t, t.TempDir(), map[string]any{"device_list": true, "device_list_keep_days": 30})
	s.seen.mu.Lock()
	for i := range maxSeenDevices {
		d, _, _ := s.seen.note(deviceFacts{ip: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)})
		d.First = d.First.Add(-24 * time.Hour) // all of them have been here for a while
	}
	s.seen.mu.Unlock()
	send(t, s, event("network_connection", "10.200.0.1", "10.200.0.2", "state", "SF"))
	if st := s.DeviceListStatus(); st.Devices != maxSeenDevices || st.NotKept != 2 || st.KeepDays != 30 {
		t.Fatalf("%+v", st)
	}
	if view, _ := s.Devices("", 10); len(view.Devices) != 10 || view.Total != maxSeenDevices {
		t.Fatal("limit")
	}
	s.seen.mu.Lock()
	s.seen.drop(func(d *SeenDevice) bool { return d.IPs[0] != "10.0.0.7" })
	left := len(s.seen.devices) + len(s.seen.byIP)
	s.seen.mu.Unlock()
	if left != 2 {
		t.Fatalf("%d left", left)
	}
}

func TestBrokenDeviceListIsPutAside(t *testing.T) {
	for name, content := range map[string]string{"cut off": `{"version":1,"devices":[{"mac":`, "other version": `{"version":9}`, "null entries": `{"version":1,"devices":[null,{"contacts":[null]}]}`} {
		folder := t.TempDir()
		if err := os.MkdirAll(filepath.Join(folder, "iot"), 0o700); err != nil {
			t.Fatal(err)
		}
		saveFile(t, filepath.Join(folder, "iot"), "devices.json", content)
		s, cp := startIn(t, folder, map[string]any{"device_list": true})
		_, err := os.Stat(filepath.Join(folder, "iot", "devices.json.unreadable"))
		if broken := name != "null entries"; broken != (err == nil) || broken != (len(cp.ofType("device_list_problem")) == 1) || broken != (s.DeviceListStatus().Problem != "") {
			t.Errorf("%s: %v, %+v", name, err, s.DeviceListStatus())
		}
		send(t, s, event("network_connection", "10.0.0.1", "10.0.0.2", "state", "SF"))
		if err := s.Stop(); err != nil {
			t.Error(err)
		}
		if data, err := os.ReadFile(filepath.Join(folder, "iot", "devices.json")); err != nil || !strings.Contains(string(data), "10.0.0.2") {
			t.Errorf("%s: %s %v", name, data, err)
		}
	}
}

func TestOwnSettingsAreChecked(t *testing.T) {
	zones := map[string]any{"ot": []any{"10.20.0.0/16"}, "office": []any{"10.1.0.0/16", "10.9.0.1"}}
	flow := func(pairs ...any) []any {
		m := map[string]any{}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i].(string)] = pairs[i+1]
		}
		return []any{m}
	}
	for name, settings := range map[string]map[string]any{
		"list not a switch":    {"device_list": "yes"},
		"days without list":    {"learn_contacts_days": 7},
		"keep without list":    {"device_list": false, "device_list_keep_days": 7},
		"no days":              {"device_list": true, "learn_contacts_days": 0},
		"half a day":           {"device_list": true, "learn_contacts_days": 0.5},
		"zones as list":        {"zones": []any{"10.0.0.0/8"}},
		"zone without list":    {"zones": map[string]any{"ot": "10.0.0.0/8"}},
		"zone empty":           {"zones": map[string]any{"ot": []any{}}},
		"bad network":          {"zones": map[string]any{"ot": []any{"10.0.0.0/33"}}},
		"bits after the range": {"zones": map[string]any{"ot": []any{"10.0.0.1/8"}}},
		"number":               {"zones": map[string]any{"ot": []any{10}}},
		"two zones":            {"zones": map[string]any{"ot": []any{"10.0.0.0/8"}, "it": []any{"10.0.0.0/8"}}},
		"name twice":           {"zones": map[string]any{"ot": []any{"10.0.0.0/8"}, "OT": []any{"10.1.0.0/16"}}},
		"flows without zones":  {"allowed_flows": flow("from", "office", "to", "ot")},
		"unknown zone":         {"zones": zones, "allowed_flows": flow("from", "offfice", "to", "ot")},
		"no to":                {"zones": zones, "allowed_flows": flow("from", "office")},
		"unknown word":         {"zones": zones, "allowed_flows": flow("from", "office", "to", "ot", "port", 1)},
		"ports as number":      {"zones": zones, "forbidden_flows": flow("from", "office", "to", "ot", "ports", 502)},
		"port too high":        {"zones": zones, "forbidden_flows": flow("from", "office", "to", "ot", "ports", []any{70000})},
		"flows as text":        {"zones": zones, "forbidden_flows": "all"},
	} {
		if ValidateSettings(settings) == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	good := map[string]any{"device_list": true, "device_list_keep_days": 30.0, "learn_contacts_days": 7, "zones": zones,
		"allowed_flows": flow("from", "10.1.0.5", "to", "OT", "ports", []any{502, 102.0}), "forbidden_flows": flow("from", "office", "to", "10.20.0.0/24")}
	if err := ValidateSettings(good); err != nil {
		t.Error(err)
	}
}

// Somebody invents 30,000 devices. The list stays short, one alert says so, the
// devices that matter stay, and a new one in the plant is still reported.
func TestInventedDevicesPushNobodyOut(t *testing.T) {
	for name, mac := range map[string]string{"made-up": "02:00:00", "copied maker": "00:11:22"} {
		s, cp, now := learned(t)
		send(t, s, claim("10.20.0.50", "00:aa:00:00:00:50"), claim("10.1.0.50", "00:aa:00:00:00:51"))
		s.at(now.Add(2 * time.Hour))
		send(t, s, claim("10.20.0.50", "00:aa:00:00:00:50"), claim("10.1.0.50", "00:aa:00:00:00:51"))
		s.tellSums()
		before := cp.count()
		for i := range 30_000 {
			send(t, s, claim(fmt.Sprintf("10.1.%d.%d", 1+i>>8&127, i&255), fmt.Sprintf("%s:%02x:%02x:%02x", mac, i>>16, i>>8&255, i&255)))
		}
		got := says(cp, "device_list_problem")
		if len(got) != 1 || !strings.HasPrefix(got[0], "MEDIUM Device List Is Full") || cp.count()-before > 3 {
			t.Fatalf("%s: %d alerts, %q", name, cp.count()-before, got)
		}
		st := s.DeviceListStatus()
		if st.Devices > maxSeenDevices || st.Devices < maxSeenDevices-roomAtOnce || st.Devices+int(st.NotKept) < 30_000 {
			t.Errorf("%s: %+v", name, st)
		}
		for _, address := range []string{"10.20.0.50", "10.1.0.50", "10.20.0.10", "10.20.0.2"} {
			if _, err := s.Devices(address, 0); err != nil {
				t.Errorf("%s: %s left the list", name, address)
			}
		}
		send(t, s, claim("10.20.0.77", "00:aa:00:00:00:77"), claim("10.20.0.78", "02:aa:00:00:00:78"))
		s.tellSums()
		all := strings.Join(says(cp, "new_device"), " ")
		if !strings.Contains(all, "MEDIUM New Device On The Network: 10.20.0.77") || !strings.Contains(all, "10.20.0.78") {
			t.Errorf("%s: a new device in the plant must be reported", name)
		}
		send(t, s, modbus("10.20.0.66", "10.20.0.10", 16))
		if got := says(cp, "ot_new_contact"); len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Nobody can leave the list: the new device of the plant has no place in it.
func TestNewPlantDeviceWithoutRoom(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), plantSettings)
	now := time.Now()
	s.seen.mu.Lock()
	for i := range maxSeenDevices {
		d, _, _ := s.seen.note(deviceFacts{ip: fmt.Sprintf("10.1.%d.%d", i>>8, i&255)})
		d.First = d.First.Add(-24 * time.Hour)
	}
	s.seen.mu.Unlock()
	s.at(now.Add(48 * time.Hour))
	for range 5 {
		send(t, s, claim("10.20.0.77", "00:aa:00:00:00:77"), claim("10.1.200.1", "00:aa:00:00:00:78"))
	}
	if got := says(cp, "new_device"); len(got) != 1 || !strings.Contains(got[0], "10.20.0.77") {
		t.Errorf("%q", got)
	}
	if got := says(cp, "device_list_problem"); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

func TestFirstDayOfTheListIsQuiet(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), map[string]any{"device_list": true})
	now := time.Now()
	for i := range 300 {
		send(t, s, claim(fmt.Sprintf("10.1.%d.%d", i>>8, i&255), fmt.Sprintf("00:11:22:33:%02x:%02x", i>>8, i&255)))
	}
	if st := s.DeviceListStatus(); cp.count() != 0 || st.NewToday != 300 {
		t.Fatalf("%d alerts, %+v", cp.count(), st)
	}
	s.at(now.Add(25 * time.Hour))
	for i := range 300 { // a delivery of new computers is one alert and one sum
		send(t, s, claim(fmt.Sprintf("10.2.%d.%d", i>>8, i&255), fmt.Sprintf("00:11:22:44:%02x:%02x", i>>8, i&255)))
	}
	s.tellSums()
	if got := says(cp, "new_device"); len(got) != 2 || !strings.HasPrefix(got[0], "LOW") || !strings.Contains(got[1], "299 more devices") {
		t.Fatalf("%q", got)
	}
}

// The clock was five years ahead when the engine started first.
func TestWrongClockEndsLearning(t *testing.T) {
	for _, restart := range []bool{true, false} {
		folder := t.TempDir()
		s, cp := startIn(t, folder, plantSettings)
		now := time.Now()
		s.at(now.AddDate(5, 0, 0))
		send(t, s, modbus("10.20.0.2", "10.20.0.10", 3))
		if restart {
			if err := s.Stop(); err != nil {
				t.Fatal(err)
			}
			s, cp = startIn(t, folder, plantSettings)
		}
		s.at(now.Add(time.Hour)) // the clock is right again
		send(t, s, modbus("10.20.0.2", "10.20.0.10", 3))
		s.at(now.Add(8 * 24 * time.Hour))
		send(t, s, modbus("10.20.0.66", "10.20.0.10", 16))
		if got := says(cp, "ot_new_contact"); len(got) != 1 || !strings.HasPrefix(got[0], "HIGH") || s.DeviceListStatus().Learning != 0 {
			t.Errorf("restart %v: %q, %+v", restart, got, s.DeviceListStatus())
		}
	}
}

func TestFirstChangeIsCounted(t *testing.T) {
	s, _, _ := learned(t)
	send(t, s, modbus("10.20.0.3", "10.20.0.10", 6)) // the historian only read until now
	view, err := s.Devices("10.20.0.10", 0)
	if err != nil || view.Devices[0].NewContacts != 1 || s.DeviceListStatus().NewContacts != 1 {
		t.Fatalf("%+v %v", view, err)
	}
	if n, _ := s.AcceptContact("10.20.0.10", "10.20.0.3"); n != 1 || s.DeviceListStatus().NewContacts != 0 {
		t.Fatal("accepted")
	}
}

// A list that could not be read again must not replace the good one.
func TestTooLongListIsNotSaved(t *testing.T) {
	folder := t.TempDir()
	s, _ := startIn(t, folder, plantSettings)
	send(t, s, modbus("10.20.0.2", "10.20.0.10", 3))
	if err := s.seen.save(true); err != nil {
		t.Fatal(err)
	}
	s.seen.mu.Lock()
	s.seen.most = 2000
	s.seen.mu.Unlock()
	for i := range 50 {
		send(t, s, modbus("10.20.0.2", fmt.Sprintf("10.20.1.%d", i), 3))
	}
	if err := s.seen.save(true); err == nil || !strings.Contains(s.DeviceListStatus().Problem, "could not be saved") {
		t.Fatalf("%v, %q", err, s.DeviceListStatus().Problem)
	}
	again, _ := startIn(t, folder, plantSettings)
	if st := again.DeviceListStatus(); st.Problem != "" || st.Devices != 2 {
		t.Fatalf("%+v", st)
	}
	// Orders with made-up names do not make one contact long.
	for i := range 200 {
		send(t, again, event("ot_command", "10.20.0.2", "10.20.0.10", "protocol", "cip", "command", fmt.Sprintf("get %040d", i)))
	}
	view, _ := again.Devices("10.20.0.10", 0)
	for _, talk := range view.Devices[0].Talks {
		if n := len(strings.Join(talk.Codes, "")); n > maxCodeBytes {
			t.Errorf("%d bytes of orders", n)
		}
	}
}
