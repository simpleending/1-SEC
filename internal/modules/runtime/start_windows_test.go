package runtime

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// These only read. Every Windows has services, and a signed command shell.
func TestReadsTheStartEntriesOfThisWindows(t *testing.T) {
	began := time.Now()
	list, err := listStartEntries()
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range list.entries {
		count[e.place]++
	}
	t.Logf("%v, not readable: %d places, in %v", count, len(list.unread), time.Since(began).Round(time.Millisecond))
	if count[placeService] < 20 || count[placeDriver] < 20 {
		t.Errorf("found %d services and %d drivers", count[placeService], count[placeDriver])
	}
}

func TestFileOriginsOnWindows(t *testing.T) {
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe") // signed by a catalog only
	own := filepath.Join(t.TempDir(), "own.exe")
	data, err := os.ReadFile(shell)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, append(data, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	got := fileOrigins([]string{shell, own, `C:\none.exe`, `HKLM\x`})
	if !got[shell].intact || got[own].intact || len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	t.Log(got[shell].text)
	if findProgram("cmd") != shell && findProgram("cmd.exe") != shell {
		t.Errorf("cmd was found at %q", findProgram("cmd"))
	}
}
