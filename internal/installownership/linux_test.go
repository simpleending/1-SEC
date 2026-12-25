//go:build linux

package installownership

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const program = "the verified program"

type place struct {
	*testing.T
	layout
	fd int
}

func newPlace(t *testing.T) place {
	t.Helper()
	uid, _ := checkedUID(int64(os.Geteuid()))
	l := layout{t.TempDir(), uid, 0o700, 0o700, 0o600, false}
	fd, err := unix.Open(l.dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return place{t, l, fd}
}

func (p place) install() error {
	return install(p.fd, p.layout, strings.NewReader(program), "v1.2.3")
}

func (p place) uninstall(apply bool) (Plan, error) {
	return uninstall(p.fd, p.layout, apply, func(layout) error { return nil })
}

func (p place) path() string { return filepath.Join(p.dir, executable) }

func (p place) must(err error) {
	p.Helper()
	if err != nil {
		p.Fatal(err)
	}
}

func TestInstallPreviewRemoveAndInstallAgain(t *testing.T) {
	p := newPlace(t)
	for range 2 {
		p.must(p.install())
		info, err := os.Stat(p.path())
		p.must(err)
		if body, _ := os.ReadFile(p.path()); string(body) != program || info.Mode().Perm() != 0o700 {
			t.Fatalf("installed %q with mode %v", body, info.Mode())
		}
		if err := p.install(); err == nil {
			t.Fatal("a second install replaced the program")
		}
		plan, err := p.uninstall(false)
		p.must(err)
		if plan.Removed || plan.Path != p.path() || plan.Version != "v1.2.3" {
			t.Fatalf("preview: %+v", plan)
		}
		if _, err := os.Stat(p.path()); err != nil {
			t.Fatal("the preview removed the program")
		}
		plan, err = p.uninstall(true)
		p.must(err)
		if _, err := os.Lstat(p.path()); !plan.Removed || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("not removed: %+v, %v", plan, err)
		}
		if _, err := p.uninstall(true); err == nil {
			t.Fatal("removed something that is not installed")
		}
	}
	entries, err := os.ReadDir(filepath.Join(p.dir, metadata))
	p.must(err)
	if len(entries) != 1 || entries[0].Name() != lockName {
		t.Fatalf("left behind: %v", entries)
	}
}

// Only the exact file that was installed may be removed.
func TestUninstallLeavesChangedFilesAlone(t *testing.T) {
	receiptPath := func(p place) string { return filepath.Join(p.dir, metadata, receiptName) }
	for name, change := range map[string]func(p place) error{
		"changed content": func(p place) error {
			return os.WriteFile(p.path(), []byte(strings.ToUpper(program)), 0o700)
		},
		"another file": func(p place) error {
			other := filepath.Join(p.dir, "other")
			return errors.Join(os.WriteFile(other, []byte(program), 0o700), os.Rename(other, p.path()))
		},
		"a link": func(p place) error {
			return errors.Join(os.Rename(p.path(), p.path()+".old"), os.Symlink(p.path()+".old", p.path()))
		},
		"a second name":   func(p place) error { return os.Link(p.path(), p.path()+".two") },
		"other rights":    func(p place) error { return os.Chmod(p.path(), 0o755) },
		"damaged receipt": func(p place) error { return os.WriteFile(receiptPath(p), []byte(`{"Schema":1`), 0o600) },
		"receipt for another place": func(p place) error {
			body, err := os.ReadFile(receiptPath(p))
			return errors.Join(err, os.WriteFile(receiptPath(p), []byte(strings.ReplaceAll(string(body), p.path(), "/usr/bin/env")), 0o600))
		},
		"receipt others can read": func(p place) error { return os.Chmod(receiptPath(p), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPlace(t)
			p.must(p.install())
			p.must(change(p))
			if plan, err := p.uninstall(true); err == nil || plan.Removed {
				t.Fatalf("removed: %+v", plan)
			}
			if _, err := os.Lstat(p.path()); err != nil {
				t.Fatal("the file is gone")
			}
		})
	}
}

func TestNothingIsRemovedWhileTheProgramRuns(t *testing.T) {
	p := newPlace(t)
	p.must(p.install())
	meta, err := openMetadata(p.fd, p.layout, false)
	p.must(err)
	defer unix.Close(meta)
	running, err := acquire(meta, p.layout, false, false)
	p.must(err)
	if _, err := p.uninstall(true); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	p.must(running.Close())
	_, err = p.uninstall(true)
	p.must(err)
}

type brokenDownload struct{}

func (brokenDownload) Read([]byte) (int, error) { return 0, errors.New("disk error") }

func TestFailedInstallLeavesNothingBehind(t *testing.T) {
	for name, source := range map[string]io.Reader{"read error": brokenDownload{}, "empty": strings.NewReader("")} {
		p := newPlace(t)
		if err := install(p.fd, p.layout, source, "v1.2.3"); err == nil {
			t.Fatalf("%s: installed", name)
		}
		entries, err := os.ReadDir(p.dir)
		p.must(err)
		staged, err := os.ReadDir(filepath.Join(p.dir, metadata))
		p.must(err)
		if len(entries) != 1 || len(staged) != 1 {
			t.Fatalf("%s: left %v and %v", name, entries, staged)
		}
		p.must(p.install())
	}
}

func TestMessagesSayWhatToDo(t *testing.T) {
	p := newPlace(t)
	p.must(os.Mkdir(filepath.Join(p.dir, installGuard), 0o700))
	if err := p.install(); err == nil || !strings.Contains(err.Error(), "rmdir '"+filepath.Join(p.dir, installGuard)+"'") {
		t.Errorf("interrupted install: %v", err)
	}
	own := unix.Stat_t{Uid: p.uid}
	if err := sharedFolder("/home/a/.local", own, p.uid); !strings.Contains(err.Error(), "chmod go-w '/home/a/.local'") {
		t.Errorf("own folder: %v", err)
	}
	if err := sharedFolder("/tmp", unix.Stat_t{Uid: p.uid + 1}, p.uid); strings.Contains(err.Error(), "chmod") {
		t.Errorf("a folder of another account: %v", err)
	}
	// The home folder check stops at the first folder that others can change.
	p.must(os.Chmod(p.dir, 0o777))
	fd, err := directoryFD(p.dir, p.uid)
	if err == nil {
		_ = unix.Close(fd)
		t.Fatal("a folder that everyone can change was accepted")
	}
	if !strings.Contains(err.Error(), "could swap the program there") {
		t.Errorf("shared folder: %v", err)
	}
}
