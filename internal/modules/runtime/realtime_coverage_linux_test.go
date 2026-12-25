package runtime

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestRealtimeFileIntegrityReportsOrdinaryPartialRegistration(t *testing.T) {
	parent := t.TempDir()
	active := filepath.Join(parent, "active")
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"realtime_enabled": true, "realtime_watch_paths": []string{active, filepath.Join(parent, "not-yet-created")},
	}}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 10)
	w := New()
	if err := w.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Stop() })
	if view := w.FileIntegrityStatus(); view.Polling != "not_configured" || view.Realtime != "degraded" ||
		view.RealtimeRoots != 2 || view.RealtimeReason != "watch_registration_incomplete" {
		t.Fatalf("some watches attached, but the requested coverage is incomplete: %+v", view)
	}
	alerts := pipeline.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 1 || !alerts[0].ObservationOnly || alerts[0].Metadata["monitor_source"] != "realtime" {
		t.Fatal("partial watch registration needs one safe observational coverage notice")
	}
}

func TestRealtimeFileIntegrityOrdinaryOverflowAndBindingLossAreNotFileChanges(t *testing.T) {
	root := t.TempDir()
	m := &linuxRealtimeFileMonitor{fd: -1, paths: []string{root}, wds: map[int]string{1: root, 2: root}}
	var gaps []string
	var changes []FileChange
	gap := func(reason string) { gaps = append(gaps, reason) }
	emit := func(change FileChange) { changes = append(changes, change) }

	// Typed notifications model ordinary kernel coverage events, not a
	// fabricated filesystem payload or any operation on a real system tree.
	m.handleWatchEvent(syscall.IN_Q_OVERFLOW, -1, "", emit, gap)
	m.handleWatchEvent(syscall.IN_IGNORED, 1, "", emit, gap)
	m.handleWatchEvent(syscall.IN_CLOSE_WRITE, 1, "retired.txt", emit, gap)
	m.handleWatchEvent(syscall.IN_CLOSE_WRITE, 2, "ordinary.txt", emit, gap)
	if len(gaps) != 2 || gaps[0] != "watch_event_gap" || gaps[1] != "watch_binding_lost" {
		t.Fatalf("lost coverage was not distinguished from a file change: %v", gaps)
	}
	if len(changes) != 1 || changes[0].Type != "close_write" || changes[0].Path != filepath.Join(root, "ordinary.txt") {
		t.Fatalf("valid unchanged watcher was lost, or missing evidence was turned into a file change: %+v", changes)
	}
}
