package installownership

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ArchivePlan covers the matching program files only. No directories, user
// data, services, or other files are inferred from the working directory.
type ArchivePlan struct{ Files, Removed []string }

func archiveNames() (string, string) {
	if runtime.GOOS == "windows" {
		return "1sec.exe", "1sec-engine.exe"
	}
	return "1sec", "1sec-engine"
}

func ArchiveUninstall(dir string, binaryOnly, apply bool) (ArchivePlan, error) {
	exe, err := os.Executable()
	if err != nil {
		return ArchivePlan{}, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return ArchivePlan{}, err
	}
	return archiveUninstall(exe, dir, binaryOnly, apply)
}

func archiveFile(root *os.Root, name string) (os.FileInfo, [32]byte, error) {
	var sum [32]byte
	st, err := root.Lstat(name)
	if err != nil {
		return nil, sum, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 512<<20 {
		return nil, sum, fmt.Errorf("%s must be a regular program file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, sum, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return nil, sum, fmt.Errorf("%s changed while opening", name)
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, st.Size()+1)); err != nil || n != st.Size() {
		return nil, sum, fmt.Errorf("cannot verify %s", name)
	}
	copy(sum[:], h.Sum(nil))
	return st, sum, nil
}

// The operator runs the same build from a separately verified extraction.
// This avoids deleting a running Windows program or using a delayed helper.
func archiveUninstall(exe, dir string, binaryOnly, apply bool) (plan ArchivePlan, err error) {
	main, side := archiveNames()
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Dir(dir) == dir || !strings.EqualFold(filepath.Base(exe), main) {
		return plan, errors.New("use a verified 1sec archive copy and an absolute installation directory")
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || canonical != dir {
		return plan, errors.New("use the real directory without links")
	}
	target, err := os.OpenRoot(dir)
	if err != nil {
		return plan, err
	}
	defer target.Close()
	for _, guard := range []string{".1sec-managed-install-v1", ".1sec-install-operation-v1"} {
		if _, err := target.Lstat(guard); !errors.Is(err, os.ErrNotExist) {
			return plan, errors.New("managed installation present or inaccessible; use its original installer")
		}
	}
	source, err := os.OpenRoot(filepath.Dir(exe))
	if err != nil {
		return plan, err
	}
	defer source.Close()
	names := []string{main}
	if !binaryOnly {
		if _, err := target.Lstat(side); !errors.Is(err, os.ErrNotExist) {
			// Remove the sidecar first. A retry must still be able to verify the main program.
			names = []string{side, main}
		}
	}
	type candidate struct {
		st   os.FileInfo
		hash [32]byte
	}
	checked := map[string]candidate{}
	for _, name := range names {
		src, want, e := archiveFile(source, name)
		if e != nil {
			return plan, fmt.Errorf("use a separate verified archive containing %s: %w", name, e)
		}
		dst, got, e := archiveFile(target, name)
		if e != nil {
			return plan, e
		}
		if os.SameFile(src, dst) || got != want {
			return plan, fmt.Errorf("%s must be a separate identical copy of this build", name)
		}
		checked[name] = candidate{dst, got}
		plan.Files = append(plan.Files, filepath.Join(dir, name))
	}
	if !apply {
		return plan, nil
	}
	for _, name := range names {
		st, sum, e := archiveFile(target, name)
		if e != nil || !os.SameFile(st, checked[name].st) || sum != checked[name].hash {
			return plan, fmt.Errorf("%s changed during verification", name)
		}
	}
	for _, name := range names {
		current, e := target.Lstat(name)
		if e != nil || !os.SameFile(current, checked[name].st) {
			return plan, fmt.Errorf("%s changed during removal", name)
		}
		if err = target.Remove(name); err != nil {
			return plan, err
		}
		plan.Removed = append(plan.Removed, filepath.Join(dir, name))
	}
	return plan, nil
}
