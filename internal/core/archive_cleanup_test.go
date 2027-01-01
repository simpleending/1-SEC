package core

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestArchiveDeletesOnlyWhatTheSettingsSay(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		days, mb int
		left     []string
	}{
		"default": {0, 0, []string{"1sec-archive-1.ndjson.gz", "1sec-archive-2.ndjson", "1sec-archive-3.ndjson.gz", "1sec-archive-4.ndjson", "1sec-archive-9.txt", "notes.ndjson"}},
		"days":    {30, 0, []string{"1sec-archive-3.ndjson.gz", "1sec-archive-4.ndjson", "1sec-archive-9.txt", "notes.ndjson"}},
		"size":    {0, 2, []string{"1sec-archive-3.ndjson.gz", "1sec-archive-4.ndjson", "1sec-archive-9.txt", "notes.ndjson"}},
		"both":    {5, 100, []string{"1sec-archive-4.ndjson", "1sec-archive-9.txt", "notes.ndjson"}},
	} {
		dir := t.TempDir()
		for file, age := range map[string]int{"1sec-archive-1.ndjson.gz": 400, "1sec-archive-2.ndjson": 40, "1sec-archive-3.ndjson.gz": 10, "1sec-archive-4.ndjson": 0, "1sec-archive-9.txt": 900, "notes.ndjson": 900} {
			path := filepath.Join(dir, file)
			if err := os.WriteFile(path, make([]byte, 1<<20), 0o600); err != nil {
				t.Fatal(err)
			}
			at := now.AddDate(0, 0, -age)
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
		a, err := NewArchiver(ArchiveConfig{Dir: dir, KeepDays: tc.days, KeepMB: tc.mb}, nil, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		a.cleanUp(now)
		var left []string
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			left = append(left, e.Name())
		}
		if !slices.Equal(left, tc.left) {
			t.Errorf("%s: %v", name, left)
		}
		if got := a.Status()["files_deleted"]; got != int64(6-len(tc.left)) {
			t.Errorf("%s: status says %v", name, got)
		}
	}
}

func TestArchiveKeepsTheFileInUse(t *testing.T) {
	dir := t.TempDir()
	var log bytes.Buffer
	a, err := NewArchiver(ArchiveConfig{Dir: dir, KeepDays: 1}, nil, zerolog.New(&log))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeRecord("event", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	defer a.closeFile()
	a.cleanUp(time.Now().AddDate(1, 0, 0))
	if entries, _ := os.ReadDir(dir); len(entries) != 1 || strings.Contains(log.String(), "deleted") { // Windows itself refuses it
		t.Fatal("deletes the file in use", log.String())
	}
}
