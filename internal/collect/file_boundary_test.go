package collect

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestNGINXReceiptClockAndPublication(t *testing.T) {
	c := NewNginxCollector("fixture", "demo")
	for _, tc := range []struct {
		clock, status, want string
		fail                int
	}{{"12/Jan/2024:11:45:00 +0530", "reported", "2024-01-12T06:15:00Z", 0},
		{"clock unavailable", "unknown", "", 1},
		{"12/Jan/2024:11:45:00 +0000", "reported", "2024-01-12T11:45:00Z", 2}} {
		calls := 0
		started := time.Now()
		ok := c.publish("192.0.2.10 - - ["+tc.clock+"] \"GET /catalog HTTP/1.1\" 404 100", func(ev *core.SecurityEvent) error {
			calls++
			a := core.NewAlert(ev, "fixture", "normal")
			if a.EventIDs[0] != ev.ID || a.Timestamp.Before(ev.Timestamp) || a.Metadata["event_timestamp"] != ev.Timestamp.UTC().Format(time.RFC3339Nano) || ev.Timestamp.Before(started) || a.Metadata["source_time_status"] != tc.status || ev.Details["source_time_status"] != tc.status {
				t.Fatal("lost source or receipt evidence")
			}
			if tc.want != "" {
				if ev.Details["source_timestamp"] != tc.want || a.Metadata["source_timestamp"] != tc.want {
					t.Fatal("wrong timestamp")
				}
			} else if ev.Details["source_timestamp"] != nil || a.Metadata["source_timestamp"] != nil {
				t.Fatal("invented clock")
			}
			if calls == tc.fail {
				return errors.New("fixture")
			}
			return nil
		}, zerolog.Nop())
		if calls != 2 || ok != (tc.fail == 0) {
			t.Fatal("line admitted before every derived event was accepted")
		}
	}
}

func TestFileBoundaryRecovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux filesystem evidence")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "access.log")
	replace := func(data string) {
		t.Helper()
		if err := os.WriteFile(source, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	replace("online\n")
	open := func() *os.File {
		f, err := os.Open(source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	session := &fileSession{dir: dir, logger: zerolog.Nop()}
	session.start(open(), source, "demo", 0)
	session.consumed([]byte("online\n"), true)
	session.save("stop")
	before := filepath.Join(dir, session.boundary.Session+"-stop.json")
	replace("online\nmissed\n")
	session.start(open(), source, "demo", 14)
	after := filepath.Join(dir, session.boundary.Session+"-start.json")
	out := filepath.Join(dir, "copy.offline")
	moved := source + ".1"
	if err := os.Rename(source, moved); err != nil {
		t.Fatal(err)
	}
	replace("online\nmissed\n")
	if _, _, err := RecoverFileGap(source, before, after, out); err == nil {
		t.Fatal("path reused by different file")
	}
	n, count, err := RecoverFileGap(moved, before, after, out)
	if err != nil || n != 7 || count != 1 {
		t.Fatalf("recovery %d %d %v", n, count, err)
	}
	if _, _, err := RecoverFileGap(moved, before, after, out); err == nil {
		t.Fatal("overwrote destination")
	}
	if data, err := os.ReadFile(out); err != nil || string(data) != "missed\n" {
		t.Fatal("wrong interval")
	}
	if err := os.WriteFile(moved, []byte("edited\nmissed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RecoverFileGap(moved, before, after, out+".offline"); err == nil {
		t.Fatal("rewritten generation")
	}
	if err := os.Truncate(moved, 3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RecoverFileGap(moved, before, after, out+".offline"); err == nil {
		t.Fatal("truncated generation")
	}
	if err := os.WriteFile(after, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundary(after, "start"); err == nil {
		t.Fatal("accepted corrupt receipt")
	}
}

func TestFileBoundaryIncomplete(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux filesystem evidence")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "log")
	if err := os.WriteFile(name, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	session := &fileSession{dir: dir, logger: zerolog.Nop()}
	session.start(f, name, "demo", 7)
	if session.digest != nil {
		t.Fatal("partial starting line")
	}
	session.start(f, name, "demo", 0)
	session.consumed([]byte("ok\n"), true)
	session.consumed([]byte("unconfirmed\n"), false)
	session.save("stop")
	if _, err := os.Stat(filepath.Join(dir, session.boundary.Session+"-stop.json")); !os.IsNotExist(err) {
		t.Fatal("claimed completion after failed publish")
	}
}
