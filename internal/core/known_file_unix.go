//go:build !windows

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// heldFile is an open file and the open folder that it is in. A name can get
// another file at any time, so each step looks again at what it really moved.
type heldFile struct {
	file   *os.File
	folder int
	name   string
}

// openFolder opens each folder on the way to a file without following a link.
func openFolder(path string) (folder int, name string, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return 0, "", errors.New("expected an absolute path of a file")
	}
	if folder, err = unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err != nil {
		return 0, "", err
	}
	steps := strings.Split(path[1:], "/")
	for _, step := range steps[:len(steps)-1] {
		next, err := unix.Openat(folder, step, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(folder)
		if err != nil {
			return 0, "", fmt.Errorf("open the folder %q without links: %w", step, err)
		}
		folder = next
	}
	return folder, steps[len(steps)-1], nil
}

// place is a name for a new file in a folder that is held open.
type place struct {
	folder int
	path   string
	name   string
}

func holdPlace(path string) (*place, error) {
	folder, name, err := openFolder(path)
	if err != nil {
		return nil, err
	}
	return &place{folder, path, name}, nil
}

func (p *place) link(from string) error { return unix.Linkat(unix.AT_FDCWD, from, p.folder, p.name, 0) }

func (p *place) create() (*os.File, error) {
	fd, err := unix.Openat(p.folder, p.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p.path), nil
}

// remove is for the file that link or create has just made.
func (p *place) remove() error { return unix.Unlinkat(p.folder, p.name, 0) }

func (p *place) close() { _ = unix.Close(p.folder) }

func holdFile(path string) (*heldFile, error) {
	folder, name, err := openFolder(path)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(folder, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(folder)
		return nil, fmt.Errorf("open the file without links: %w", err)
	}
	h := &heldFile{os.NewFile(uintptr(fd), path), folder, name}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		h.close()
		return nil, err
	}
	if st.Nlink != 1 {
		h.close()
		return nil, fmt.Errorf("the file has %d names; moving one would leave the others", st.Nlink)
	}
	return h, nil
}

func (h *heldFile) path() string { return h.file.Name() }

func (h *heldFile) close() {
	_ = h.file.Close()
	_ = unix.Close(h.folder)
}

// isAt reports whether this name in the folder is the open file.
func (h *heldFile) isAt(folder int, name string) bool {
	var open, there unix.Stat_t
	return unix.Fstat(int(h.file.Fd()), &open) == nil && unix.Fstatat(folder, name, &there, unix.AT_SYMLINK_NOFOLLOW) == nil && // #nosec G115 -- a descriptor is small
		open.Dev == there.Dev && open.Ino == there.Ino
}

func (h *heldFile) moveTo(path string) error {
	to, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(to)
	name := filepath.Base(path)
	return h.rename(to, name)
}

// rename moves what has the name now, and puts it back if that is another file.
// The new name is random and nobody else can write in the quarantine folder.
func (h *heldFile) rename(to int, name string) error {
	if err := unix.Renameat(h.folder, h.name, to, name); err != nil {
		if errors.Is(err, unix.EXDEV) {
			return errOtherVolume
		}
		return err
	}
	if h.isAt(to, name) {
		return nil
	}
	var st unix.Stat_t
	if unix.Fstatat(to, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR { // has no second name
		return errors.Join(errNotTheFile, unix.Renameat(to, name, h.folder, h.name))
	}
	if err := unix.Linkat(to, name, h.folder, h.name, 0); err != nil { // never replaces a file
		return fmt.Errorf("another file took the name and is now %s in the quarantine folder: %w", name, err)
	}
	return errors.Join(errNotTheFile, unix.Unlinkat(to, name, 0))
}

// remove gives the file a name that nobody waits for before it deletes it.
func (h *heldFile) remove() error {
	name := ".1sec-" + uuid.NewString()
	if err := h.rename(h.folder, name); err != nil {
		return err
	}
	return unix.Unlinkat(h.folder, name, 0)
}
