// Package reportfile publishes complete offline reports to new files.
package reportfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WriteNew sends an omitted path or "-" to stdout. A named file must be
// new. Render must return any write error, including buffered flushes.
func WriteNew(path string, stdout io.Writer, render func(io.Writer) error) error {
	if path == "" || path == "-" {
		return render(stdout)
	}
	// Avoid generating a potentially large report when we already know it
	// cannot be saved. Link below is what prevents concurrent replacement.
	if _, err := os.Lstat(path); err == nil {
		return exists(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".1sec-report-*")
	if err != nil {
		return err
	}
	return publish(path, f, render)
}

func exists(path string) error {
	return fmt.Errorf("%w for %q, choose a new report filename", os.ErrExist, path)
}

type stagedFile interface {
	io.WriteCloser
	Name() string
	Sync() error
}

func fill(f stagedFile, render func(io.Writer) error) (err error) {
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := render(f); err != nil {
		return err
	}
	return f.Sync()
}

func publish(path string, f stagedFile, render func(io.Writer) error) (err error) {
	name := f.Name()
	defer func() {
		if cleanup := os.Remove(name); cleanup != nil {
			err = errors.Join(err, fmt.Errorf("removing temporary report: %w", cleanup))
		}
	}()
	if err = fill(f, render); err != nil {
		return err
	}
	// Never fall back to copying or renaming over a late arrival.
	if err = os.Link(name, path); errors.Is(err, os.ErrExist) {
		return exists(path)
	}
	if err != nil {
		return fmt.Errorf("could not save new report (hard links required): %w", err)
	}
	return nil
}
