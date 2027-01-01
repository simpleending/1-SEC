package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestOwnWritesDoNotRaiseAlerts(t *testing.T) {
	root := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = filepath.Join(root, "data", "nats")
	cfg.Alerts.ReviewDir = filepath.Join(root, "reviews")
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"realtime_enabled": false, "watch_paths": []string{root},
	}}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 50)
	w := New()
	if err := w.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Stop() })
	alerts := func(path string) int {
		before := len(pipeline.GetAlerts(core.SeverityInfo, 50))
		w.emitFileChange(FileChange{Path: path, Type: "modified", settled: true}, "realtime") // not held for a pass
		return len(pipeline.GetAlerts(core.SeverityInfo, 50)) - before
	}
	meta := filepath.Join(root, "data", "nats", "jetstream", "obs", "rust-engine", "meta.inf")
	if err := os.MkdirAll(filepath.Dir(meta), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(meta, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		filepath.Join(root, "data", "nats", "jetstream", "1.blk"): 0,
		filepath.Join(root, "reviews", "a.json"):                  0,
		"/run/log/journal/0123/system.journal":                    0,
		meta:                                                      0,
		// Everything else is still reported.
		filepath.Join(root, "data", "nats", "drop.sh"):     1,
		filepath.Join(root, "data", "nats-other", "1.blk"): 1,
		filepath.Join(root, "data", "other.txt"):           1,
		filepath.Join(root, "jetstream", "meta.inf"):       1,
		"/run/log/journal/0123/run.sh":                     1,
	} {
		if got := alerts(path); got != want {
			t.Errorf("%s: %d alerts, want %d", path, got, want)
		}
	}
}

func TestOwnFolderSeenThroughAnotherName(t *testing.T) {
	root := t.TempDir()
	data, alias := filepath.Join(root, "data"), filepath.Join(root, "alias")
	if err := os.MkdirAll(filepath.Join(data, "nats"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data, alias); err != nil {
		t.Skip("links need extra permission here")
	}
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = filepath.Join(data, "nats")
	own := findOwnFiles(cfg, []string{root})
	if !own.routine(FileChange{Path: filepath.Join(alias, "nats", "gone.blk"), Type: "deleted"}) {
		t.Error("the engine's own file was not recognised through a second name")
	}
	if own.routine(FileChange{Path: filepath.Join(alias, "other.txt"), Type: "modified"}) {
		t.Error("a file outside the data folder was treated as the engine's own")
	}
}

func TestOwnFolderNeverSilencesAWatchedFolder(t *testing.T) {
	root := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = root
	for _, watched := range []string{root, filepath.Join(root, "inside")} {
		own := findOwnFiles(cfg, []string{watched})
		if own.routine(FileChange{Path: filepath.Join(root, "inside", "a.txt"), Type: "modified"}) {
			t.Errorf("a data folder of %s silenced the watched folder %s", root, watched)
		}
	}
}
