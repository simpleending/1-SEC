package core

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// A damaged stream that nobody uses any more must not make the engine unhealthy
// or restart its store again and again. A damaged stream in use must.
func TestDamagedPartsOfTheStore(t *testing.T) {
	old := busStorageCheck
	busStorageCheck = 50 * time.Millisecond
	defer func() { busStorageCheck = old }()
	cfg := reviewConfig(t)
	b, err := NewEventBus(&cfg.Bus, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.js.AddStream(&nats.StreamConfig{Name: rustMatchesStream, Subjects: []string{rustMatchesSubject}}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	damaged := false
	_ = filepath.WalkDir(cfg.Bus.DataDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(filepath.ToSlash(p), rustMatchesStream+"/meta.inf") {
			damaged = os.WriteFile(p, nil, 0o600) == nil
		}
		return nil
	})
	if !damaged {
		t.Fatal("nothing was damaged")
	}
	if b, err = NewEventBus(&cfg.Bus, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for range 20 {
		if err := b.StorageError(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := b.PublishEvent(NewSecurityEvent("x", "login_failure", SeverityLow, "s")); err != nil {
		t.Error(err)
	}
	if n, ok := b.GetMetrics()["store_restarts"]; !ok || n != 0 {
		t.Errorf("the store was started again %d times (reported: %v)", n, ok)
	}
	if !b.usesStream(eventStreamName) || !b.usesStream(alertStreamName) || b.usesStream(rustMatchesStream) {
		t.Error("the streams in use are not known")
	}
}
