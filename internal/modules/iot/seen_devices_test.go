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
		s.seen.note(deviceFacts{ip: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)})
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
