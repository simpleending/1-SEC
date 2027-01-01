package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
)

const deviceAnswer = `{"devices":[
 {"ips":["10.20.0.66"],"mac":"02:11:22:33:44:66","private_mac":true,"first_seen":"2027-01-01T10:00:00Z","last_seen":"2027-01-01T11:00:00Z"},
 {"name":"plc-1","ips":["10.20.0.10","10.20.0.11"],"mac":"00:11:22:33:44:10","vendor":"Acme","model":"PLC 9","firmware_version":"1.0","protocols":["modbus"],"zone":"ot","first_seen":"2026-12-01T10:00:00Z","last_seen":"2027-01-01T11:00:00Z","new_contact_count":1,
  "contacts":[{"partner":"10.20.0.66","port":502,"protocol":"modbus","codes":["16"],"changes":true,"new":true,"first_seen":"2027-01-01T10:00:00Z","last_seen":"2027-01-01T11:00:00Z"}]},
 {"name":"plc-1","ips":["10.20.0.12"],"first_seen":"2026-12-02T10:00:00Z","last_seen":"2027-01-01T11:00:00Z"},
 {"name":"no address","first_seen":"2026-12-02T10:00:00Z","last_seen":"2027-01-01T11:00:00Z"}],
 "total":4,"not_kept":0,"since":"2026-12-01T10:00:00Z","learn_contacts_days":7}`

func TestDevicesCommand(t *testing.T) {
	var one struct {
		Devices []json.RawMessage `json:"devices"`
	}
	_ = json.Unmarshal([]byte(deviceAnswer), &one)
	port, last := agentEngine(t, map[string]string{
		"GET /api/v1/devices?limit=20000":                   deviceAnswer,
		"GET /api/v1/devices?device=10.20.0.10&limit=20000": fmt.Sprintf(`{"devices":[%s],"total":4,"learn_contacts_days":7}`, one.Devices[1]),
		"POST /api/v1/devices/accept":                       `{"accepted":1}`,
		"POST /api/v1/devices/forget":                       `{"forgotten":1}`,
	})
	run := func(args ...string) string {
		t.Helper()
		out, problems, code := agentCommand(t, "", append([]string{"devices", "--port", port}, args...)...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, problems)
		}
		return out
	}
	if out := run(); !strings.Contains(out, "plc-1") || !strings.Contains(out, "made-up MAC") || !strings.Contains(out, "1 new contact(s)") || !strings.Contains(out, "4 of 4 devices") {
		t.Error(out)
	}
	if out := run("show", "10.20.0.10"); !strings.Contains(out, "Who talks to it") || !strings.Contains(out, "10.20.0.66") || !strings.Contains(out, "10.20.0.11") {
		t.Error(out)
	}
	if out := run("accept", "10.20.0.10", "10.20.0.66"); !strings.Contains(out, "now count as normal") || !strings.Contains(last(), `"partner":"10.20.0.66"`) {
		t.Error(out, last())
	}
	if out := run("forget", "10.20.0.10"); !strings.Contains(out, "left the list") {
		t.Error(out)
	}
	for _, args := range [][]string{{"show"}, {"export", "x"}, {"delete", "x"}, {"accept"}, {"accept", "a", "b", "c"}} {
		if _, problems, code := agentCommand(t, "", append([]string{"devices"}, args...)...); code == 0 || !strings.Contains(problems, "1sec devices") {
			t.Errorf("%v must be refused: %s", args, problems)
		}
	}
}

// What export writes must be usable as device_inventory.
func TestExportedDevicesAreAnInventory(t *testing.T) {
	var view iot.DeviceView
	if err := json.Unmarshal([]byte(deviceAnswer), &view); err != nil {
		t.Fatal(err)
	}
	data, notes, err := exportDevices(view)
	if err != nil || len(notes) != 3 || strings.Count(string(data), `"id"`) != 3 {
		t.Fatalf("%s %v %v", data, notes, err)
	}
	file := filepath.Join(t.TempDir(), "devices.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Modules[iot.ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"device_inventory": file}}
	module := iot.New()
	if err := module.Start(t.Context(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	defer module.Stop()
	if st := module.DeviceInventoryStatus(); st.Devices != 3 || st.UndatedDevices != 0 && time.Now().After(view.Devices[0].Last) {
		t.Fatalf("%+v", st)
	}
	if _, _, err := exportDevices(iot.DeviceView{}); err == nil {
		t.Error("an empty list is no inventory")
	}
}
