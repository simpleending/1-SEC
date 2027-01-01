package iot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makerFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "makers")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMakersByHardwareAddress(t *testing.T) {
	ieee := makerFile(t, "\xef\xbb\xbfRegistry,Assignment,Organization Name,Organization Address\r\n"+
		"MA-L,001122,\"Acme, Inc.\",\"1 Road\r\nTown\"\r\nMA-L,0055DA,IEEE Registration Authority,x\r\nMA-L,00AABB,Private,\r\nMA-L,XYZ,Nobody,\r\nMA-L,001133,Ending \u200e,\r\n")
	small := makerFile(t, "Registry,Assignment,Organization Name,Organization Address\nMA-M,0055DA1,Small Maker,x\nMA-S,0055DA2F3,Smaller Maker,x\n")
	shark := makerFile(t, "# a comment\n00:00:0C         \tCisco       \tCisco Systems, Inc\n00:1B:C5:01:20:00/36\tTiny\tTiny Works\n8C:1F:64\tShort\n")
	names, err := loadMakers(map[string]any{"device_list": true, "maker_files": []any{ieee, small, shark}})
	if err != nil {
		t.Fatal(err)
	}
	for mac, want := range map[string]string{
		"00:11:22:33:44:55": "Acme, Inc.",
		"00:11:33:00:00:01": "Ending",
		"00:55:da:12:34:56": "Small Maker",
		"00:55:da:2f:3f:ff": "Smaller Maker",
		"00:55:da:99:00:00": "", // only the IEEE itself is known
		"00:aa:bb:00:00:01": "",
		"00:00:0c:07:ac:01": "Cisco Systems, Inc",
		"00:1b:c5:01:2f:ff": "Tiny Works",
		"00:1b:c5:01:3f:ff": "",
		"8c:1f:64:00:00:01": "Short",
		"02:11:22:33:44:55": "", // made up by the device
		"":                  "",
	} {
		if got := names.of(mac); got != want {
			t.Errorf("%q: %q, not %q", mac, got, want)
		}
	}
	if got := makerNames(nil).of("00:11:22:33:44:55"); got != "" {
		t.Error(got)
	}
}

func TestMakerSettings(t *testing.T) {
	good := makerFile(t, "00:00:0C\tCisco\tCisco Systems, Inc\n")
	for want, settings := range map[string]map[string]any{
		"needs device_list":  {"maker_files": []any{good}},
		"must be a list":     {"device_list": true, "maker_files": good},
		"hold file paths":    {"device_list": true, "maker_files": []any{7}},
		"cannot be read":     {"device_list": true, "maker_files": []any{good + ".missing"}},
		"no maker was found": {"device_list": true, "maker_files": []any{makerFile(t, "\x1f\x8b packed")}},
	} {
		if err := ValidateSettings(settings); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestDeviceListNamesTheMakerOfTheCard(t *testing.T) {
	file := makerFile(t, "00:11:22\tAcme\tAcme Works\n")
	s, _ := startIn(t, t.TempDir(), map[string]any{"device_list": true, "maker_files": []any{file}})
	send(t, s, event("device_connect", "10.0.0.1", "", "mac_address", "00:11:22:33:44:55"),
		event("device_connect", "10.0.0.2", "", "mac_address", "00:11:22:33:44:66", "vendor", "Other"))
	for address, want := range map[string][2]string{"10.0.0.1": {"", "Acme Works"}, "10.0.0.2": {"Other", "Acme Works"}} {
		view, err := s.Devices(address, 0)
		if err != nil || len(view.Devices) != 1 || view.Devices[0].Vendor != want[0] || view.Devices[0].CardMaker != want[1] {
			t.Errorf("%s: %v %+v", address, err, view.Devices)
		}
	}
}
