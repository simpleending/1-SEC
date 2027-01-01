package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestStarterReadsSignInsFromTheJournal(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	cfg := core.DefaultConfig()
	plan := starterPlan{signIns: journalSignIns}.apply(cfg, "linux", nil)
	want := core.CollectorConfig{Type: "journald", Tag: "sign-ins"}
	if !cfg.Collectors.Enabled || len(cfg.Collectors.Sources) != 1 || !reflect.DeepEqual(cfg.Collectors.Sources[0], want) {
		t.Fatalf("%+v", cfg.Collectors)
	}
	if screen := plan.startScreen("0.7.2", "linux"); !strings.Contains(screen, "Sign-ins, from the systemd journal") || !strings.Contains(screen, "blocks it") {
		t.Fatal(screen)
	}

	cfg.Bus.DataDir = "data"
	cfg.DefaultJournalState()
	if got := cfg.Collectors.Sources[0].CheckpointDir; got != filepath.Join("data", "collectors") {
		t.Fatal("no folder for the place in the journal:", got)
	}
	err := cfg.Collectors.Validate()
	if runtime.GOOS == "linux" && err != nil || runtime.GOOS != "linux" && (err == nil || !strings.Contains(err.Error(), "Linux")) {
		t.Fatal(err)
	}
	cfg.Collectors.Sources[0] = core.CollectorConfig{Type: "journald", LogPath: "/var/log/auth.log"}
	if err := cfg.Collectors.Validate(); err == nil {
		t.Fatal("log_path has no meaning for journald")
	}

	dir := t.TempDir()
	present := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(present, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// An auth log that exists, readable or not, keeps the journal out.
	if absent(filepath.Join(dir, "secure"), present) || !absent(filepath.Join(dir, "secure"), filepath.Join(dir, "none")) {
		t.Fatal("absent")
	}
}
