//go:build windows || linux || darwin

package installownership

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Only a user-owned standalone installation can opt in to in-place updates.
// A recognizable layout is eligibility, never proof of the executable bytes.
var errPortable = errors.New("use the original installation manager or a verified standalone archive")
var errCurrent = errors.New("the installed program differs from the signed release; keeping it unchanged")

func portableLocation(home, path string) error {
	main, _ := archiveNames()
	dir := filepath.Dir(path)
	rel, err := filepath.Rel(home, dir)
	if err != nil || !filepath.IsAbs(home) || !filepath.IsLocal(rel) || rel == "." || filepath.Base(path) != main || filepath.Clean(path) != path {
		return errPortable
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return errPortable
	}
	for here := dir; ; here = filepath.Dir(here) {
		st, e := os.Lstat(here)
		if e != nil || !st.IsDir() || !portableOwner(here, st) {
			return errPortable
		}
		if here == home {
			break
		}
		if filepath.Dir(here) == here {
			return errPortable
		}
	}
	switch filepath.ToSlash(rel) {
	case ".local/bin", "bin", "AppData/Local/Programs/1sec":
	default:
		// A manually extracted official standalone archive contains these two
		// sibling files. Never treat an arbitrary directory as an installation.
		for _, name := range []string{"README.md", "install.sh"} {
			st, e := os.Lstat(filepath.Join(dir, name))
			if e != nil || !st.Mode().IsRegular() {
				return errPortable
			}
		}
	}
	return standaloneOnly(dir)
}

func standaloneOnly(dir string) error {
	for _, name := range []string{"1sec-engine", "1sec-engine.exe", "BUNDLE.md", ".1sec-managed-install-v1", ".1sec-install-operation-v1"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return errPortable
		}
	}
	return nil
}

func currentPortable() (string, error) {
	if !portableUser() {
		return "", errPortable
	}
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if err = portableLocation(home, path); err != nil {
		return "", err
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || !portableOwner(path, st) {
		return "", errPortable
	}
	return path, nil
}

func Portable() bool { _, err := currentPortable(); return err == nil }

// Long-lived commands take a shared lease on this executable, without adding
// any file to a read-only archive. The updater holds both inodes exclusively.
func portableRuntimeLease() (func(), error) {
	path, err := currentPortable()
	if err != nil {
		return func() {}, nil
	}
	f, err := lockProgram(path, false)
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

type PortableUpdate struct {
	path     string
	old      *os.File
	original os.FileInfo
	verified bool
	expected [sha256.Size]byte
	// On Windows the running image can stay locked until this process exits.
	Backup string
}

func BeginPortable() (*PortableUpdate, error) {
	path, err := currentPortable()
	if err != nil {
		return nil, err
	}
	return beginPortable(path)
}

func beginPortable(path string) (*PortableUpdate, error) {
	f, err := lockProgram(path, true)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 320<<20 || !portableOwner(path, st) || !sameProgram(path, st) || !uniqueProgram(f) {
		f.Close()
		return nil, errPortable
	}
	return &PortableUpdate{path: path, old: f, original: st}, nil
}

func (u *PortableUpdate) Close() error { return u.old.Close() }

func sameProgram(path string, want os.FileInfo) bool {
	got, err := os.Lstat(path)
	return err == nil && got.Mode().IsRegular() && os.SameFile(got, want)
}

func programHash(r io.Reader) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, (320<<20)+1))
	if err != nil {
		return sum, err
	}
	if n < 1 || n > 320<<20 {
		return sum, errors.New("invalid program size")
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (u *PortableUpdate) unchanged() error {
	if !sameProgram(u.path, u.original) || !uniqueProgram(u.old) {
		return errCurrent
	}
	if _, err := u.old.Seek(0, io.SeekStart); err != nil {
		return err
	}
	got, err := programHash(u.old)
	if err != nil || got != u.expected {
		return errCurrent
	}
	return standaloneOnly(filepath.Dir(u.path))
}

// VerifyCurrent is called only with a program from the signed current release.
func (u *PortableUpdate) VerifyCurrent(r io.Reader) error {
	u.verified = false
	sum, err := programHash(r)
	if err != nil {
		return err
	}
	u.expected = sum
	if err = u.unchanged(); err != nil {
		return err
	}
	u.verified = true
	return nil
}

// Apply stages the verified replacement on the same volume and re-checks the
// original under the lease. Never remove a path that has changed identity.
func (u *PortableUpdate) Apply(program io.Reader, confirm func(string) error) error {
	if !u.verified || confirm == nil || program == nil {
		return errCurrent
	}
	u.verified = false
	dir := filepath.Dir(u.path)
	f, err := os.CreateTemp(dir, ".1sec-update-*.tmp")
	if err != nil {
		return err
	}
	staged := f.Name()
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	defer func() {
		if sameProgram(staged, info) {
			_ = os.Remove(staged)
		}
	}()
	expected, err := programHash(io.TeeReader(program, f))
	if err == nil {
		err = preserveProgram(u.old, f, u.original)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	candidate, err := lockProgram(staged, true)
	if err != nil {
		return err
	}
	defer candidate.Close()
	actual, err := programHash(candidate)
	if err != nil || actual != expected || !sameProgram(staged, info) || !uniqueProgram(candidate) {
		return errors.New("staged program changed")
	}
	if err = u.unchanged(); err != nil {
		return err
	}
	backup, restore, err := publishPortable(u.path, staged)
	if err != nil {
		return err
	}
	u.Backup = backup
	if !sameProgram(u.path, info) || !sameProgram(backup, u.original) {
		return fmt.Errorf("installation changed during replacement; inspect %q", backup)
	}
	if err = syncProgramDir(dir); err == nil {
		err = confirm(u.path)
	}
	if err != nil {
		if !sameProgram(u.path, info) || !sameProgram(backup, u.original) {
			return fmt.Errorf("installation changed before rollback; inspect %q: %w", backup, err)
		}
		if rollback := restore(); rollback != nil {
			return fmt.Errorf("could not restore previous program from %q: %w", backup, errors.Join(err, rollback))
		}
		u.Backup = ""
		if syncErr := syncProgramDir(dir); syncErr != nil {
			return errors.Join(err, syncErr)
		}
		return fmt.Errorf("previous program restored: %w", err)
	}
	if sameProgram(backup, u.original) && os.Remove(backup) == nil {
		u.Backup = ""
	}
	return nil
}
