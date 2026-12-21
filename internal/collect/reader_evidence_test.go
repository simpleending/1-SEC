package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestReaderEvidenceLifecycle(t *testing.T) {
	m := NewManager(zerolog.Nop())
	path := filepath.Join(t.TempDir(), "private-name.log")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "nginx", LogPath: path, Tag: "private-tag"}}}
	start := func() {
		t.Helper()
		if err := m.StartAll(context.Background(), cfg, nil); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(fn func(*FileEvidence) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if fn(m.FileEvidence()) {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timeout %+v", m.FileEvidence())
	}
	write(path, "before\n")
	start()
	defer m.StopAll()
	if s := m.FileEvidence(); s.Starts != 1 || s.Active != 1 || s.Waiting != 1 || s.LastLine != nil {
		t.Fatal(s)
	}
	appendLine := func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString("private-ordinary-note\npartial")
		if closeErr := f.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
	}
	appendLine()
	wait(func(s *FileEvidence) bool {
		return s.Unconfirmed == 1 && s.Lines == 1 && s.Waiting == 0 && s.LastLine != nil
	})
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	wait(func(s *FileEvidence) bool { return s.Impaired == 1 && s.Interruptions == 1 })
	write(path, "ordinary\n")
	wait(func(s *FileEvidence) bool {
		return s.Impaired == 0 && s.Rotations == 1 && s.Lines == 2 && s.Partial == 1
	})
	m.StopAll()
	if s := m.FileEvidence(); s.Active != 0 || s.Waiting != 0 || s.Impaired != 0 {
		t.Fatal(s)
	}
	write(path, "retained\nrecords\n")
	start()
	appendLine()
	wait(func(s *FileEvidence) bool { return s.Starts == 2 && s.Lines == 3 && s.Unconfirmed == 3 })
	m.StopAll()
	b, err := json.Marshal(m.FileEvidence())
	if err != nil || strings.Contains(string(b), "private-") || strings.Contains(string(b), "ordinary") {
		t.Fatal("private values in summary")
	}
}
