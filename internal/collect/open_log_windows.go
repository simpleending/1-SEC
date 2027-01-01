package collect

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Share rename/delete permission with the log owner. Our handle is read-only.
// Holding an ordinary os.Open handle on Windows prevents rename-based rotation.
func openFollowingLog(path string) (*os.File, error) {
	return openDeletable(path, windows.FILE_ATTRIBUTE_NORMAL)
}

// listFolder opens a folder to list it. Nobody can delete a folder that
// os.Open holds, not even for the moment that the list takes.
func listFolder(path string) (*os.File, error) {
	return openDeletable(path, windows.FILE_FLAG_BACKUP_SEMANTICS) // needed for folders
}

func openDeletable(path string, flags uint32) (*os.File, error) {
	full, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}
