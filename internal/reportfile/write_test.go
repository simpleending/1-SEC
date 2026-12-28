package reportfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeText(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

func expectFiles(t *testing.T, dir string, n int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != n {
		t.Fatalf("directory contents %v, want %d files: %v", entries, n, err)
	}
}

func TestNewOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "summary file.csv")
	var out bytes.Buffer
	if err := WriteNew(path, &out, writeText("complete")); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []string{path, dir} {
		if err := WriteNew(existing, &out, writeText("replacement")); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	if err := WriteNew(filepath.Join(dir, "absent", "file"), &out, writeText("lost")); err == nil {
		t.Fatal("missing parent")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "complete" || out.Len() != 0 {
		t.Fatal(err, string(data), out.String())
	}
	expectFiles(t, dir, 1)
}

func TestStream(t *testing.T) {
	for _, path := range []string{"", "-"} {
		var out bytes.Buffer
		if err := WriteNew(path, &out, writeText("sample")); err != nil || out.String() != "sample" {
			t.Fatal(path, err, out.String())
		}
		if err := WriteNew(path, &out, func(io.Writer) error { return io.ErrClosedPipe }); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	}
}

func TestPublishAfterComplete(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "final")
	err := WriteNew(path, io.Discard, func(w io.Writer) error {
		if err := writeText("unfinished")(w); err != nil {
			return err
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("partial report visible")
		}
		return errors.New("render interrupted")
	})
	if err == nil || err.Error() != "render interrupted" {
		t.Fatal(err)
	}
	expectFiles(t, dir, 0)
}

// A file can appear after the initial existence check. Keep the late
// arrival even when every concurrent renderer has already written bytes.
func TestConcurrentWriters(t *testing.T) {
	const n = 8
	dir := t.TempDir()
	path := filepath.Join(dir, "result")
	type result struct {
		content string
		err     error
	}
	done := make(chan result, n)
	ready := make(chan struct{}, n)
	release := make(chan struct{})
	for i := range n {
		go func() {
			content := strings.Repeat(fmt.Sprintf("writer %d\n", i), 4096)
			entered := false
			err := WriteNew(path, io.Discard, func(w io.Writer) error {
				entered = true
				err := writeText(content)(w)
				ready <- struct{}{}
				<-release
				return err
			})
			if !entered {
				ready <- struct{}{}
			}
			done <- result{content, err}
		}()
	}
	for range n {
		<-ready
	}
	_, before := os.Stat(path)
	close(release)
	var winner string
	for range n {
		got := <-done
		if got.err == nil {
			if winner != "" {
				t.Error("multiple successes")
			}
			winner = got.content
		} else if !errors.Is(got.err, os.ErrExist) {
			t.Error(got.err)
		}
	}
	if !errors.Is(before, os.ErrNotExist) {
		t.Error("report visible while rendering")
	}
	data, err := os.ReadFile(path)
	if err != nil || winner == "" || string(data) != winner {
		t.Fatal("output differs from the sole successful writer", err)
	}
	expectFiles(t, dir, 1)
}

type interruptedFile struct {
	*os.File
	writeErr, syncErr, closeErr error
	closed                      bool
}

func (f *interruptedFile) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.File.Write(p)
}
func (f *interruptedFile) Sync() error { return f.syncErr }
func (f *interruptedFile) Close() error {
	f.closed = true
	return errors.Join(f.File.Close(), f.closeErr)
}

func TestStorageFailures(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "new")
	for _, stage := range []string{"write", "sync", "close", "sync and close"} {
		t.Run(stage, func(t *testing.T) {
			file, err := os.CreateTemp(dir, "staged-*")
			if err != nil {
				t.Fatal(err)
			}
			f := &interruptedFile{File: file}
			if stage == "write" {
				f.writeErr = io.ErrShortWrite
			}
			if strings.Contains(stage, "sync") {
				f.syncErr = errors.New("sync failed")
			}
			if strings.Contains(stage, "close") {
				f.closeErr = errors.New("close failed")
			}
			err = publish(dest, f, func(w io.Writer) error {
				_, err := w.Write([]byte("report"))
				return err
			})
			if !f.closed || err == nil {
				t.Fatal("storage failure lost")
			}
			for _, cause := range []error{f.writeErr, f.syncErr, f.closeErr} {
				if cause != nil && !errors.Is(err, cause) {
					t.Fatal("cause missing", cause)
				}
			}
			expectFiles(t, dir, 0)
		})
	}
}
