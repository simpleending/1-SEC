package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type seenChanges struct {
	mu      sync.Mutex
	changes map[string]int
	gaps    []string
}

func watchFolder(t *testing.T, root string) *seenChanges {
	t.Helper()
	r := &seenChanges{changes: map[string]int{}}
	m := newRealtimeFileMonitor([]string{root})
	ctx, cancel := context.WithCancel(context.Background())
	err := m.Start(ctx,
		func(c FileChange) { r.mu.Lock(); r.changes[c.Path]++; r.mu.Unlock() },
		func(g string) { r.mu.Lock(); r.gaps = append(r.gaps, g); r.mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); m.Close() })
	return r
}

func (r *seenChanges) wait(t *testing.T, path string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		r.mu.Lock()
		n := r.changes[path]
		r.mu.Unlock()
		if n > 0 {
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("%s was not reported; seen %v, gaps %v", path, r.changes, r.gaps)
}

func write(t *testing.T, path string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func mkdir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Real files, real kernel records: every name must come out as it was written.
func TestRealFilesAreNamedCorrectly(t *testing.T) {
	root := t.TempDir()
	r := watchFolder(t, root)
	var want []string
	for i := range 200 {
		want = append(want, write(t, filepath.Join(root, fmt.Sprintf("%0*d.sh", i%23+1, i))))
	}
	want = append(want, write(t, filepath.Join(root, "x")))
	for _, path := range want {
		r.wait(t, path)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.gaps) > 0 {
		t.Fatal(r.gaps)
	}
	known := map[string]bool{}
	for _, path := range want {
		known[path] = true
	}
	for path := range r.changes {
		if !known[path] {
			t.Fatalf("made-up path %q", path)
		}
	}
}

func TestFilesInNewAndRenamedFolders(t *testing.T) {
	root := t.TempDir()
	mkdir(t, filepath.Join(root, "a", "sub"))
	r := watchFolder(t, root)
	for i := range 50 { // written before the watch on the new folder can exist
		r.wait(t, write(t, filepath.Join(mkdir(t, filepath.Join(root, fmt.Sprint("new", i), "deep")), "x.sh")))
	}
	if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	r.wait(t, write(t, filepath.Join(root, "b", "two.sh")))
	r.wait(t, write(t, filepath.Join(root, "b", "sub", "three.sh")))

	// Moved out of sight: nothing is reported under the old name any more.
	outside := filepath.Join(t.TempDir(), "gone")
	if err := os.Rename(filepath.Join(root, "b"), outside); err != nil {
		t.Skip("another file system:", err)
	}
	time.Sleep(200 * time.Millisecond)
	write(t, filepath.Join(outside, "sub", "later.sh"))
	r.wait(t, write(t, filepath.Join(root, "end.sh")))
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changes[filepath.Join(root, "b", "sub", "later.sh")] > 0 || len(r.gaps) > 0 {
		t.Fatal(r.changes, r.gaps)
	}
}

func TestOnlyARealLossDegradesCoverage(t *testing.T) {
	root := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"realtime_enabled": true, "realtime_watch_paths": []string{root}}}
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	w := New()
	if err := w.Start(context.Background(), nil, p, cfg); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	for i := range 20 {
		d := mkdir(t, filepath.Join(root, fmt.Sprint("tmp.", i)))
		if err := os.RemoveAll(d); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if s := w.FileIntegrityStatus(); s.Realtime != "observed" {
		t.Fatalf("temporary folders degraded the coverage: %+v", s)
	}
	w.setRealtimeCoverage("degraded", "watch_registration_incomplete")
	w.setRealtimeCoverage("degraded", "watch_event_gap")
	w.setRealtimeCoverage("degraded", "watch_event_gap")
	n := 0
	for _, a := range p.GetAlerts(core.SeverityInfo, 100) {
		if a.Metadata["coverage_state"] == "degraded" {
			n++
		}
	}
	if n != 2 {
		t.Fatal("coverage alerts:", n)
	}
}

func TestNetworkDriveBelowAWatchedFolderIsLeftOut(t *testing.T) {
	root := t.TempDir()
	drive := filepath.Join(root, "drive")
	for _, dir := range []string{"drive/deep/deeper", "local/deep"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	realDevice, realRemote := deviceOf, isRemoteDrive
	t.Cleanup(func() { deviceOf, isRemoteDrive = realDevice, realRemote })
	deviceOf = func(path string) uint64 {
		if path == drive {
			return 2
		}
		return 1
	}
	asked := 0
	isRemoteDrive = func(path string) bool { asked++; return path == drive }

	m := newRealtimeFileMonitor([]string{root}).(*linuxRealtimeFileMonitor)
	var gaps []string
	if err := m.Start(t.Context(), func(FileChange) {}, func(gap string) { gaps = append(gaps, gap) }); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.wds) != 3 || len(gaps) != 1 || gaps[0] != "network_drive_not_watched" || asked != 1 {
		t.Errorf("watched %v, gaps %v, asked %d times", m.wds, gaps, asked)
	}
}

func TestStoppedWatcherDoesNotStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := newRealtimeFileMonitor([]string{t.TempDir()}).(*linuxRealtimeFileMonitor)
	if err := m.Start(ctx, func(FileChange) {}, func(string) {}); err == nil || m.fd >= 0 {
		t.Error("started after the stop:", err)
	}
}
