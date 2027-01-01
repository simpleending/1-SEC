package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// sysTree builds a small /sys. links says where each entry of block leads.
type sysTree struct {
	t     *testing.T
	root  string
	links map[string]string
}

func newSysTree(t *testing.T) *sysTree {
	tree := &sysTree{t: t, root: t.TempDir(), links: map[string]string{}}
	tree.write("block/.keep", "")
	return tree
}

func (s *sysTree) write(path, value string) {
	s.t.Helper()
	full := filepath.Join(s.root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(value+"\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sysTree) disk(name, hardware string, attributes map[string]string) {
	s.write("block/"+name+"/.keep", "") // stands for the link
	dir := hardware + "/block/" + name
	s.write(dir+"/size", "1000")
	for key, value := range attributes {
		s.write(dir+"/"+key, value)
	}
	s.links[name] = filepath.Join(s.root, filepath.FromSlash(dir))
}

func (s *sysTree) usb(name, port, serial string, attributes map[string]string) {
	device := "devices/pci0000/usb1/" + port
	for key, value := range map[string]string{"idVendor": "0781", "idProduct": "5581", "manufacturer": "SanDisk", "product": "Ultra\x1b[31m\nfake", "serial": serial} {
		s.write(device+"/"+key, value)
	}
	s.disk(name, device+"/"+port+"_1.0/host6/target6/lun0", attributes)
}

func (s *sysTree) list() ([]storageDevice, error) {
	return listSysStorage(s.root, func(path string) (string, error) {
		if dir, ok := s.links[filepath.Base(path)]; ok {
			return dir, nil
		}
		return "", os.ErrNotExist
	})
}

func TestSysListsRemovableStorageOnly(t *testing.T) {
	tree := newSysTree(t)
	tree.usb("sdb", "1-1", "SERIAL-AAA", map[string]string{"removable": "1"})
	tree.usb("sdc", "1-2", "SERIAL-BBB", map[string]string{"removable": "0"}) // an external disk
	tree.usb("sdd", "1-3", "", map[string]string{"removable": "1"})
	tree.usb("sde", "1-4", "EMPTY", map[string]string{"removable": "1", "size": "0"})
	tree.disk("sda", "devices/pci0000/ata1/host0/target0/lun0", map[string]string{"removable": "0"})
	tree.disk("nvme0n1", "devices/pci0000/nvme/nvme0", map[string]string{"removable": "0"})
	tree.disk("mmcblk0", "devices/platform/mmc0/card0", map[string]string{"removable": "0", "device/type": "MMC"})
	tree.disk("mmcblk1", "devices/platform/mmc1/card1", map[string]string{"removable": "0", "device/type": "SD", "device/name": "SD32G", "device/serial": "0xabc"})
	tree.disk("sr0", "devices/pci0000/ata2/host1", map[string]string{"removable": "1"})
	tree.disk("loop0", "devices/virtual", map[string]string{"removable": "1"})
	tree.write("block/sdz/.keep", "") // gone while it was read

	devices, err := tree.list()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range devices {
		got = append(got, d.slot+" "+d.bus)
	}
	if want := []string{"mmcblk1 sd", "sdb usb", "sdc usb", "sdd usb"}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
	usb := devices[1]
	hash := usb.serialHash()
	if len(hash) != 16 || usb.allowAs() != "0781:5581:"+hash || devices[3].allowAs() != "0781:5581" {
		t.Fatal(usb.allowAs(), devices[3].allowAs())
	}
	if strings.ContainsAny(storageText(usb.product), "\n\x1b") || len(storageText(strings.Repeat("é", 500))) != 128 {
		t.Fatal("device text is not cleaned")
	}
	if _, err := listSysStorage(filepath.Join(tree.root, "none"), filepath.EvalSymlinks); err == nil {
		t.Fatal("a missing tree must be an error")
	}
}

func TestUSBWatchReportsOnlyNewDevices(t *testing.T) {
	tree := newSysTree(t)
	tree.usb("sdb", "1-1", "SERIAL-AAA", map[string]string{"removable": "1"})
	allowedSerial := storageDevice{serial: "SERIAL-OK"}.serialHash()
	settings, err := parseUSBSettings(map[string]any{"usb_watch": true, "usb_allowed": []any{"serial:" + strings.ToUpper(allowedSerial)}})
	if err != nil {
		t.Fatal(err)
	}
	var fail error
	var reported []string
	watch := newUSBWatch(settings, func() ([]storageDevice, error) {
		if fail != nil {
			return nil, fail
		}
		return tree.list()
	}, func(d storageDevice, severity core.Severity) {
		reported = append(reported, d.slot+" "+severity.String())
	})

	now := time.Now()
	watch.check(now)
	if len(reported) != 0 {
		t.Fatal("what was there at the start must not be reported", reported)
	}
	tree.usb("sdc", "1-2", "SERIAL-BBB", map[string]string{"removable": "1"})
	tree.usb("sdd", "1-3", "SERIAL-OK", map[string]string{"removable": "1"})
	watch.check(now)
	watch.check(now)
	if !slices.Equal(reported, []string{"sdc MEDIUM"}) || watch.status.Allowed != 1 {
		t.Fatal(reported, watch.status)
	}
	fail = errors.New("cannot read") // a failed check must not look like removal
	watch.check(now)
	fail = nil
	watch.check(now)
	if len(reported) != 1 || watch.status.FailedChecks != 1 || watch.status.State != "watching" || watch.status.DevicesPresent != 3 {
		t.Fatal(reported, watch.status)
	}
	removed := tree.links["sdc"]
	delete(tree.links, "sdc")
	watch.check(now)
	tree.links["sdc"] = removed
	watch.check(now)
	if !slices.Equal(reported, []string{"sdc MEDIUM", "sdc MEDIUM"}) {
		t.Fatal("connected again is reported again", reported)
	}
}

func TestUSBWatchBoundsItsAlerts(t *testing.T) {
	var devices []storageDevice
	count := 0
	watch := newUSBWatch(usbSettings{}, func() ([]storageDevice, error) { return devices, nil },
		func(_ storageDevice, severity core.Severity) {
			if severity != core.SeverityLow {
				t.Fatal("without an allow list the severity is low", severity)
			}
			count++
		})
	now := time.Now()
	watch.check(now)
	for i := range maxStorageDevices + 3 {
		devices = append(devices, storageDevice{slot: "sd" + strings.Repeat("x", i)})
	}
	watch.check(now)
	if count != maxStorageAlerts || watch.status.NotReported != maxStorageDevices-maxStorageAlerts || watch.status.NotChecked != 3 {
		t.Fatal(count, watch.status)
	}
}

func TestUSBSettings(t *testing.T) {
	for _, bad := range []map[string]any{
		{"usb_watch": "yes"},
		{"usb_allowed": "0781:5581"},
		{"usb_allowed": []any{}},
		{"usb_allowed": []any{"SanDisk"}},
		{"usb_allowed": []any{781}},
	} {
		if err := ValidateUSBSettings(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
	if s, err := parseUSBSettings(map[string]any{}); err != nil || s.enabled {
		t.Fatal("off by default", s, err)
	}
}

func TestUSBWatchInTheModule(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"process_monitor": false, "autostart_watch": false, "realtime_enabled": false, "usb_watch": true,
	}}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 10)
	var alerts []*core.Alert
	pipeline.AddHandler(func(a *core.Alert) { alerts = append(alerts, a) })
	w := New()
	if usbSupported {
		if err := w.Start(context.Background(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		if _, ok := w.Evidence()["usb_watch"]; !ok {
			t.Fatal("no status")
		}
	} else {
		w.pipeline = pipeline
	}
	w.reportStorage(storageDevice{slot: "sdb", bus: "usb", vendorID: "0781", productID: "5581", product: "A\r\nB", serial: "SECRET-SERIAL"}, core.SeverityLow)
	if len(alerts) != 1 {
		t.Fatal(len(alerts))
	}
	a := alerts[0]
	if !a.ObservationOnly || a.Severity != core.SeverityLow || a.Module != ModuleName || a.Metadata["serial_hash"] == nil ||
		len(a.Mitigations) != 3 || strings.ContainsAny(a.Description, "\r\n") {
		t.Fatalf("%+v", a)
	}
	for _, value := range a.Metadata {
		if text, ok := value.(string); ok && strings.Contains(text, "SECRET-SERIAL") {
			t.Fatal("the serial number itself must not be stored")
		}
	}
}
