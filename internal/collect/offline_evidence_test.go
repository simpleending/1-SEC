package collect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func writeOfflineEvidence(t *testing.T, name, data string, mode int) {
	t.Helper()
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|mode, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(data)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatalf("sample write %v %v", err, closeErr)
	}
}

func awaitLine(t *testing.T, ch <-chan string, expected string) {
	t.Helper()
	select {
	case line := <-ch:
		if line != expected {
			t.Fatalf("got %q, expected %q", line, expected)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("timed out waiting for %q", expected)
	}
}

func TestOfflineEvidenceRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sample.log")
	writeOfflineEvidence(t, path, "previous\n", os.O_TRUNC)
	lines := make(chan string, 10)
	start := func() *fileSession { return &fileSession{dir: dir, logger: zerolog.Nop()} }
	follow := func(s *fileSession) func() {
		stop, err := tailFileWithReceipts(context.Background(), path, "sample", func(line string) bool { lines <- line; return true }, s, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return stop
	}
	first := start()
	stop := follow(first)
	writeOfflineEvidence(t, path, "online\n", os.O_APPEND)
	awaitLine(t, lines, "online")
	stop()
	writeOfflineEvidence(t, path, "during pause\n", os.O_APPEND)
	second := start()
	stop = follow(second)
	writeOfflineEvidence(t, path, "current\n", os.O_APPEND)
	awaitLine(t, lines, "current")
	stop()
	if len(lines) != 0 {
		t.Fatal("unexpected replay")
	}
	before := filepath.Join(dir, first.boundary.Session+"-stop.json")
	after := filepath.Join(dir, second.boundary.Session+"-start.json")
	output := filepath.Join(dir, "gap.offline")
	n, count, err := RecoverFileGap(path, before, after, output)
	if runtime.GOOS != "linux" {
		if err == nil || n != 0 || count != 0 {
			t.Fatal("unsupported platform claimed recovery")
		}
		return
	}
	if err != nil || n != 13 || count != 1 {
		t.Fatalf("gap %d %d %v", n, count, err)
	}
	raw, err := os.ReadFile(output)
	if err != nil || string(raw) != "during pause\n" {
		t.Fatal("wrong offline interval")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RecoverFileGap(path, before, after, output+".offline"); err == nil {
		t.Fatal("lost retention treated as recovered")
	}
}

func TestOfflineEvidenceGenerationBoundaries(t *testing.T) {
	for _, trial := range []string{"startup-fragment", "rename", "truncate"} {
		t.Run(trial, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sample.log")
			initial := "preexisting complete line\n"
			if trial == "startup-fragment" {
				initial = "preexisting part"
			}
			writeOfflineEvidence(t, path, initial, os.O_TRUNC)
			lines := make(chan string, 8)
			stop, err := tailFile(context.Background(), path, func(s string) { lines <- s }, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if trial == "startup-fragment" {
				writeOfflineEvidence(t, path, "ial\nwhole\n", os.O_APPEND)
				awaitLine(t, lines, "whole")
				return
			}
			writeOfflineEvidence(t, path, "record\n", os.O_APPEND)
			awaitLine(t, lines, "record")
			if trial == "rename" {
				if err := os.Rename(path, path+".1"); err != nil {
					t.Fatal(err)
				}
			}
			writeOfflineEvidence(t, path, "fresh\n", os.O_TRUNC)
			awaitLine(t, lines, "fresh")
			stop()
			if len(lines) != 0 {
				t.Fatal("old generation delivered again")
			}
		})
	}
}
