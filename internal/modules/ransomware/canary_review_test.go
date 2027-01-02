package ransomware

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func reviewCanaries(t *testing.T, dir string) (*canaryMonitor, *[]string) {
	t.Helper()
	var got []string
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	m := &canaryMonitor{
		ctx: ctx, dirs: []string{dir}, run: func(f func()) { go f() }, named: map[string]bool{}, look: make(chan struct{}, 1),
		stateFile: filepath.Join(t.TempDir(), "state.json"),
		redeploys: map[string]int{}, unopened: map[string]int{}, away: map[string]string{}, reported: map[string]bool{},
		held: map[string]time.Time{}, mentioned: map[string]bool{}, seen: map[string]*core.ProcessRun{}, several: map[string]bool{},
		report: func(together []canaryFinding) bool {
			for _, f := range together {
				got = append(got, f.change)
			}
			return true
		},
		warn: func(string, error) {},
	}
	if err := m.deploy(nil); err != nil {
		t.Fatal(err)
	}
	return m, &got
}

func TestCanariesSurviveAnAbsentFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "share")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	m, got := reviewCanaries(t, dir)
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	m.scan()
	m.scan()
	if len(*got) != 0 || len(m.files) != 2 || m.failures != 1 {
		t.Fatal("an absent folder:", *got, len(m.files), m.failures)
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	m.scan()
	for _, f := range m.files {
		if err := os.WriteFile(f.Path, []byte("encrypted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m.scan()
	if strings.Join(*got, ",") != "modified,modified" {
		t.Fatal("after its return:", *got)
	}
}

// A share that comes and goes for months must not collect watchers.
func TestOneWatcherAfterManyReturns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "share")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	m, _ := reviewCanaries(t, dir)
	var running atomic.Int32
	m.run = func(f func()) {
		running.Add(1)
		go func() { defer running.Add(-1); f() }()
	}
	for range 3 {
		for _, move := range [][2]string{{dir, dir + ".away"}, {dir + ".away", dir}} {
			// On Windows, the watcher can hold the folder for a moment.
			for end := time.Now().Add(10 * time.Second); os.Rename(move[0], move[1]) != nil; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(end) {
					t.Skip("this system does not let a watched folder be moved")
				}
			}
			m.scan()
		}
	}
	for end := time.Now().Add(20 * time.Second); running.Load() > 1; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d watchers run", running.Load())
		}
	}
}

func TestCanaryIsReportedOnceWhileItCannotBeReplaced(t *testing.T) {
	dir := t.TempDir()
	m, got := reviewCanaries(t, dir)
	if err := os.Remove(m.files[0].Path); err != nil {
		t.Fatal(err)
	}
	m.files[0].Prefix = filepath.Join("missing", "x") // creation fails
	m.scan()
	m.scan()
	if len(*got) != 1 || len(m.files) != 2 {
		t.Fatal(*got, len(m.files))
	}
	m.files[0].Prefix = canaryPrefixes[0]
	m.scan()
	if len(*got) != 1 || inspectCanary(m.files[0]) != "" {
		t.Fatal("not replaced later:", *got)
	}
}
