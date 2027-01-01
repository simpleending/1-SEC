package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWaitingAlertSurvivesAFileThatIsReadForAMoment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // Go shares no right to delete, so a rename over it fails
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(150 * time.Millisecond); _ = f.Close() }()
	if err := writeSynced(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "new" {
		t.Fatalf("holds %q", data)
	}
}
