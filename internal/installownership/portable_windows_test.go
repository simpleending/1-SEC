//go:build windows

package installownership

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestV071PortableWindowsOrigin(t *testing.T) {
	_, path := portableFixture(t)
	const origin = "[ZoneTransfer]\r\nZoneId=3\r\n"
	if err := os.WriteFile(path+":Zone.Identifier", []byte(origin), 0600); err != nil {
		t.Fatal(err)
	}
	u, err := beginPortable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err = u.VerifyCurrent(strings.NewReader("fixture-1sec.exe")); err != nil {
		t.Fatal(err)
	}
	if err = u.Apply(strings.NewReader("replacement"), func(installed string) error {
		data, e := os.ReadFile(installed + ":Zone.Identifier")
		if e != nil {
			return e
		}
		if !bytes.Equal(data, []byte(origin)) {
			t.Fatal("download-origin metadata changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestV071WindowsNoMissingLaunchPath(t *testing.T) {
	_, path := portableFixture(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stage := path + ".fixture"
	if _, _, err := publishPortable(path, stage); err == nil {
		t.Fatal("missing stage succeeded")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, original) {
		t.Fatal("original lost", err)
	}
	if err = os.WriteFile(stage, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(stage+".previous", []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := publishPortable(path, stage); err == nil {
		t.Fatal("overwrote existing backup")
	}
	if b, err := os.ReadFile(stage + ".previous"); err != nil || string(b) != "unrelated" {
		t.Fatal("existing backup changed")
	}
	if err = os.Remove(stage + ".previous"); err != nil {
		t.Fatal(err)
	}
	backup, restore, err := publishPortable(path, stage)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "second" {
		t.Fatal("replacement missing", err)
	}
	if b, err := os.ReadFile(backup); err != nil || !bytes.Equal(b, original) {
		t.Fatal("backup missing", err)
	}
	if err = restore(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, original) {
		t.Fatal("restore failed", err)
	}
}
