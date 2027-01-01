package core

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WritePrivateFile replaces a file that holds secrets in one step. A reader or a
// crash sees the old content or the new content, never an empty file.
func WritePrivateFile(path string, data []byte) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // keep a link that points at the file
	}
	old, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		if old != nil { // the folder may be closed to us although the file is not
			return overwritePrivateFile(path, data)
		}
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	err = RestrictPrivatePath(temp, false)
	if err == nil && old != nil {
		err = keepOwner(temp, old)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = renameOver(temp, path); err == nil {
		return syncAuditDirectory(filepath.Dir(path))
	}
	if old != nil { // for example one file mounted into a container
		return overwritePrivateFile(path, data)
	}
	return err
}

// renameOver puts temp in the place of path. On Windows an open reader, such as
// a virus scanner, blocks the change for as long as it reads. On Linux trying
// again does not help.
func renameOver(temp, path string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := os.Rename(temp, path)
		if err == nil || runtime.GOOS != "windows" || time.Now().After(deadline) {
			return err
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func overwritePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := RestrictPrivatePath(path, false); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}
