//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

func isAdministrator() bool { return os.Geteuid() == 0 }

func systemServiceOf(m *serviceManager) (systemService, error) {
	switch runtime.GOOS {
	case "linux":
		return systemdService{m}, nil
	case "darwin":
		return launchdService{m}, nil
	}
	return nil, fmt.Errorf("1sec service works on Linux with systemd, macOS and Windows, not on %s", runtime.GOOS)
}

// systemTool finds a program only where the system keeps its own.
func systemTool(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("the program %s is missing", name)
}

const systemToolPath = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"

// onlyAdministratorsChange refuses a program that another account could swap.
// The system starts it, so that account would get the rights of the service.
func onlyAdministratorsChange(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		real, err = filepath.EvalSymlinks(filepath.Dir(path))
	}
	if err != nil {
		return err
	}
	// The folder of a link counts too: whoever may write there can point it elsewhere.
	folder, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(rootOwnsAll(real), rootOwnsAll(folder))
}

func rootOwnsAll(path string) error {
	for here := path; ; here = filepath.Dir(here) {
		info, err := os.Lstat(here)
		if err != nil {
			return err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 {
			return fmt.Errorf("%s does not belong to root, so another account could change what the system starts", here)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("other accounts can change %s. To fix it, run: sudo chmod go-w '%s'", here, here)
		}
		if here == filepath.Dir(here) {
			return nil
		}
	}
}

// closedFolder makes a folder that only root can use.
func closedFolder(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return errors.Join(err, fmt.Errorf("%s is not a plain folder", path))
	}
	if err := onlyAdministratorsChange(path); err != nil {
		return err
	}
	return os.Chmod(path, 0o700) // #nosec G302 -- a folder needs the right to enter
}

func openForRemoval(string) error { return nil } // root can delete everything
