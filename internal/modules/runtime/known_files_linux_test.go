package runtime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/knownbad"
)

// A program that deletes itself, or has a name that looks like another one, is
// still read through its process.
func TestKnownFileOfADeletedProgram(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep program")
	}
	data, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	list := filepath.Join(dir, "list")
	if err := os.WriteFile(list, fmt.Appendf(nil, "%x\n", sha256.Sum256(append(data, 'x'))), 0o600); err != nil {
		t.Fatal(err)
	}
	checker, err := knownbad.Open(knownbad.Config{Lists: []string{list}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"evil", "evil "} {
		path := filepath.Join(dir, name)
		for attempt := 1; ; attempt++ {
			if err := os.WriteFile(path, append(data, 'x'), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(path, "30")
			cmd.Args[0] = "sleep"
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			proc, link := fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid), ""
			for range 200 { // until the new program runs
				if link, err = os.Readlink(proc); link == path+" (deleted)" {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			found := 0
			k := newKnownFilesForTest(checker, func(knownFileJob, knownbad.Result) { found++ })
			k.check(context.Background(), knownFileJob{event: &core.SecurityEvent{}, path: cleanProcessText(link, maxProcessPathBytes), open: proc})
			_, gone := os.Readlink(proc)
			_ = cmd.Process.Kill()
			ended := cmd.Wait()
			if found == 1 {
				break
			}
			t.Logf("%q: not found (%+v), %v, %v, ended with %v", link, k.snapshot(), err, gone, ended)
			if gone == nil || attempt == 3 { // else it ended by itself, so there was nothing to look at
				t.Fail()
				break
			}
		}
	}
}

func TestKnownFileDoesNotWaitForAPipe(t *testing.T) {
	dir := t.TempDir()
	list, pipe := filepath.Join(dir, "list"), filepath.Join(dir, "pipe")
	if err := os.WriteFile(list, fmt.Appendf(nil, "%x\n", sha256.Sum256(nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	checker, err := knownbad.Open(knownbad.Config{Lists: []string{list}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := checker.File(context.Background(), pipe); done <- err }()
	select {
	case err := <-done:
		if err != knownbad.ErrSkipped {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}
