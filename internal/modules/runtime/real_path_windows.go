package runtime

import (
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// realPath follows every kind of link. filepath.EvalSymlinks leaves out the
// junctions of Windows, which anybody can make.
func realPath(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, 1024)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err == nil && int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // #nosec G115 -- a path is short
	}
	if err != nil {
		return "", err
	}
	text := windows.UTF16ToString(buf[:n])
	if share, ok := strings.CutPrefix(text, `\\?\UNC\`); ok {
		return `\\` + share, nil
	}
	return filepath.Clean(strings.TrimPrefix(text, `\\?\`)), nil
}

// everyoneReads is not answered on Windows: its access lists are long.
func everyoneReads(string, fs.FileInfo) bool { return false }
