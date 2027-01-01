package runtime

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func writeOrdinaryFIMFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFileIntegrityOrdinaryRootUnavailabilityIsNotDeletion(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "watched")
	detached := filepath.Join(base, "temporarily-offline")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ordinary.txt")
	writeOrdinaryFIMFixture(t, path, "routine original")
	fim := NewFileIntegrityMonitor([]string{root}, time.Minute)
	fim.BaselineScan()
	if err := os.Rename(root, detached); err != nil {
		t.Fatal(err)
	}
	if changes := fim.Scan(); len(changes) != 0 {
		t.Errorf("an unavailable monitored directory is not evidence of %d deletions", len(changes))
	}
	if err := os.Rename(detached, root); err != nil {
		t.Fatal(err)
	}
	if changes := fim.Scan(); len(changes) != 0 {
		t.Errorf("restoration with unchanged contents reported %d changes", len(changes))
	}
	writeOrdinaryFIMFixture(t, path, "routine revised")
	if changes := fim.Scan(); len(changes) != 1 || changes[0].Type != "modified" ||
		changes[0].Path != path || changes[0].OldHash == changes[0].NewHash {
		t.Errorf("confirmed modification not reported correctly: %+v", changes)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if changes := fim.Scan(); len(changes) != 1 || changes[0].Path != path || changes[0].Type != "deleted" {
		t.Errorf("confirmed removal under an accessible root was lost: %+v", changes)
	}
	writeOrdinaryFIMFixture(t, path, "routine new record")
	if changes := fim.Scan(); len(changes) != 1 || changes[0].Path != path || changes[0].Type != "created" {
		t.Errorf("confirmed creation under an accessible root was lost: %+v", changes)
	}
}

func TestFileIntegrityConfirmsExplicitFileDeletionFromReadableParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watched.txt")
	writeOrdinaryFIMFixture(t, path, "explicit regular file")
	fim := NewFileIntegrityMonitor([]string{path}, time.Minute)
	fim.BaselineScan()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if changes := fim.Scan(); len(changes) != 1 || changes[0].Path != path || changes[0].Type != "deleted" {
		t.Errorf("an explicitly tracked file in a readable directory really disappeared: %+v", changes)
	}
}
func TestFileIntegrityOrdinaryReadErrorKeepsLastHashAndChecksOtherFiles(t *testing.T) {
	root := t.TempDir()
	unavailable := filepath.Join(root, "may-be-unreadable.txt")
	available := filepath.Join(root, "ordinary-neighbor.txt")
	writeOrdinaryFIMFixture(t, unavailable, "ordinary original A")
	writeOrdinaryFIMFixture(t, available, "ordinary original B")
	fim := NewFileIntegrityMonitor([]string{root}, time.Minute)
	fim.BaselineScan()
	oldHash := fim.baseline[unavailable].Hash
	writeOrdinaryFIMFixture(t, available, "ordinary revised B")

	result := fim.scan(context.Background(), false, func(path string) (string, error) {
		if path == unavailable {
			return "", &os.PathError{Op: "read", Path: path, Err: fs.ErrPermission}
		}
		return hashFile(path)
	})
	if result.unknown != 1 || len(result.changes) != 1 ||
		result.changes[0].Path != available || result.changes[0].Type != "modified" {
		t.Fatalf("partial read did not preserve the valid neighboring change: %+v", result)
	}
	if got := fim.baseline[unavailable].Hash; got == "" || got != oldHash {
		t.Fatal("a transient read error discarded the last known hash")
	}
	writeOrdinaryFIMFixture(t, unavailable, "ordinary revised A")
	if changes := fim.Scan(); len(changes) != 1 || changes[0].Path != unavailable ||
		changes[0].Type != "modified" || changes[0].OldHash != oldHash {
		t.Errorf("recovered read did not compare with the last known contents: %+v", changes)
	}
}

func TestFileIntegrityPollingCoverageTransitionsStayObservational(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "polled")
	missing := filepath.Join(base, "temporarily-offline")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	writeOrdinaryFIMFixture(t, filepath.Join(root, "ordinary.txt"), "ordinary unchanged input")
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"watch_paths": []string{root}, "scan_interval_seconds": 0, "realtime_enabled": false,
	}}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 10)
	w := New()
	if err := w.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Stop() })
	if w.fim.interval != defaultFIMInterval {
		t.Fatal("invalid poll interval should not create an invalid ticker")
	}
	waitUntil := time.Now().Add(2 * time.Second)
	for w.FileIntegrityStatus().Polling != "observed" && time.Now().Before(waitUntil) {
		time.Sleep(time.Millisecond)
	}
	if view := w.FileIntegrityStatus(); view.Polling != "observed" || view.PollingRoots != 1 || view.PollingUnknown != 0 {
		t.Fatalf("first harmless baseline not observed: %+v", view)
	}
	if err := os.Rename(root, missing); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if changes := w.pollFileIntegrity(); changes != 0 {
			t.Fatal("unreadable root must not emit file changes")
		}
	}
	if view := w.FileIntegrityStatus(); view.Polling != "degraded" || view.PollingUnknown != 1 {
		t.Fatalf("missing root did not mark degraded polling: %+v", view)
	}
	alerts := pipeline.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 1 || !alerts[0].ObservationOnly || alerts[0].Type != "file_integrity_coverage" ||
		alerts[0].Metadata["coverage_state"] != "degraded" {
		t.Fatal("expected one observation-only degraded notice, not a repeated or enforceable alert")
	}
	if err := os.Rename(missing, root); err != nil {
		t.Fatal(err)
	}
	w.pollFileIntegrity()
	if view := w.FileIntegrityStatus(); view.Polling != "observed" || view.PollingUnknown != 0 {
		t.Fatalf("complete polling did not restore coverage: %+v", view)
	}
	alerts = pipeline.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 2 || alerts[0].Metadata["coverage_state"] != "observed" || !alerts[0].ObservationOnly {
		t.Fatal("recovery should add one observation-only notice")
	}
}
