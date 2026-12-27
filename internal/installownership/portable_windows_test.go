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
