package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func usbTree(t *testing.T, files map[string]string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows allows no colon in a file name")
	}
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestUSBBlockAndBack(t *testing.T) {
	const at = "sys/bus/usb/devices/"
	root := usbTree(t, map[string]string{
		"run/udev/control": "", "sys/bus/usb/drivers_probe": "",
		at + "1-1/idVendor": "0781", at + "1-1/idProduct": "5581", at + "1-1/serial": "4C53 00", at + "1-1/product": "Backup\x1b[31m",
		at + "1-1:1.0/bInterfaceClass": "08", at + "1-1:1.0/authorized": "1",
		at + "1-2/idVendor": "1209", at + "1-2/idProduct": "0001", at + "1-2/serial": `x", RUN+="/bin/evil`,
		at + "1-2:1.0/bInterfaceClass": "03", at + "1-2:1.0/authorized": "1", at + "1-2:1.1/bInterfaceClass": "08", at + "1-2:1.1/authorized": "1",
		at + "1-3/idVendor": "046d", at + "1-3/idProduct": "c31c", at + "1-3:1.0/bInterfaceClass": "03",
	})
	reloads, broken := 0, error(nil)
	b := usbBlocker{root: root, reload: func() error { reloads++; return broken }}
	stay, err := b.connected()
	if err != nil || len(stay) != 2 || strings.Contains(stay[0].String(), "\x1b") {
		t.Fatalf("%+v %v", stay, err)
	}
	broken = errors.New("no answer")
	if err := b.block(stay); err == nil {
		t.Fatal("a rule that udev did not take counts as done")
	}
	if on, err := b.active(); on || err != nil {
		t.Fatal("the rule stayed", err)
	}
	broken = nil
	if err := b.block(stay); err != nil {
		t.Fatal(err)
	}
	rule, err := os.ReadFile(filepath.Join(root, usbRuleFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`ATTRS{idVendor}=="0781", ATTRS{idProduct}=="5581", ATTRS{serial}=="4C53 00", GOTO=`, `ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", GOTO=`, `ATTR{authorized}="0"`} {
		if strings.Count(string(rule), want) != 1 {
			t.Errorf("%s is missing in\n%s", want, rule)
		}
	}
	if strings.Contains(string(rule), "RUN") {
		t.Errorf("a serial number became a part of the rule:\n%s", rule)
	}

	part := filepath.Join(root, at+"1-1:1.0/authorized")
	if err := os.WriteFile(part, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := b.status(&out); err != nil || !strings.Contains(out.String(), "New USB storage is blocked") || !strings.Contains(out.String(), "  blocked  Backup") {
		t.Errorf("%v\n%s", err, out.String())
	}
	if was, err := b.allow(); !was || err != nil {
		t.Fatal(was, err)
	}
	if now := b.text(at + "1-1:1.0/authorized"); now != "1" || b.text("sys/bus/usb/drivers_probe") != "1-1:1.0" {
		t.Errorf("the device stayed blocked: %q", now)
	}
	if was, err := b.allow(); was || err != nil || reloads != 3 {
		t.Error(was, err, reloads)
	}
}

func TestUSBSerialThatARuleCannotHold(t *testing.T) {
	for serial, exact := range map[string]bool{"4C53 00": true, "AB:01-2.3": true, "": false, " 12": false, "1*": false, "1|2": false, `1"`: false, "$a": false} {
		if (usbStorage{serial: serial}).exact() != exact {
			t.Errorf("%q: exact is not %v", serial, exact)
		}
	}
}

func TestUSBBlockLeavesOtherRulesAlone(t *testing.T) {
	root := usbTree(t, map[string]string{"run/udev/control": "", usbRuleFile[1:]: "# mine"})
	b := usbBlocker{root: root, reload: func() error { return nil }}
	if b.block(nil) == nil {
		t.Error("overwrote the file of somebody else")
	}
	if _, err := b.allow(); err == nil {
		t.Error("removed the file of somebody else")
	}
	if err := os.Remove(filepath.Join(root, usbRuleFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "run/udev/control")); err != nil {
		t.Fatal(err)
	}
	if b.block(nil) == nil {
		t.Error("blocked without udev")
	}
}
