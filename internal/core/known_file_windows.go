package core

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// heldFile is open for reading and for moving. While it is open, no program can
// write to the file, and a move or a removal is about this file, not its name.
type heldFile struct{ file *os.File }

func holdFile(path string) (*heldFile, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	raw, err := windows.CreateFile(name, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open the file to move it: %w", err)
	}
	h := &heldFile{os.NewFile(uintptr(raw), path)}
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(raw, &info); err == nil {
		switch {
		case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !sameName(raw, name):
			err = errors.New("the path goes through a link")
		case info.NumberOfLinks != 1:
			err = fmt.Errorf("the file has %d names; moving one would leave the others", info.NumberOfLinks)
		}
	}
	if err != nil {
		h.close()
		return nil, err
	}
	return h, nil
}

// sameName reports whether the open file is really at this path, also when the
// path is written with the short names of old programs.
func sameName(h windows.Handle, asked *uint16) bool {
	var real, long [windows.MAX_LONG_PATH]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &real[0], uint32(len(real)), 0)
	m, err2 := windows.GetLongPathName(asked, &long[0], uint32(len(long)))
	if err != nil || err2 != nil || int(n) >= len(real) || int(m) >= len(long) {
		return false
	}
	return strings.EqualFold(strings.TrimPrefix(windows.UTF16ToString(real[:n]), `\\?\`), windows.UTF16ToString(long[:m]))
}

func (h *heldFile) close() { _ = h.file.Close() }

func (h *heldFile) moveTo(path string) error {
	name, err := windows.UTF16FromString(path)
	if err != nil {
		return err
	}
	// FILE_RENAME_INFO with the name behind it. Nothing at the new place is replaced.
	type rename struct {
		replace uint32
		folder  windows.Handle
		bytes   uint32
		name    [1]uint16
	}
	buf := make([]uint64, (unsafe.Sizeof(rename{})+uintptr(len(name))*2)/8+1)
	r := (*rename)(unsafe.Pointer(&buf[0]))                                                                                                             // #nosec G103 -- the call takes this layout
	r.bytes = uint32(len(name)-1) * 2                                                                                                                   // #nosec G115 -- a path is short
	copy(unsafe.Slice(&r.name[0], len(name)), name)                                                                                                     // #nosec G103 -- the buffer was made for it
	err = windows.SetFileInformationByHandle(windows.Handle(h.file.Fd()), windows.FileRenameInfo, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8)) // #nosec G103 G115
	if errors.Is(err, windows.ERROR_NOT_SAME_DEVICE) {
		return errOtherVolume
	}
	h.letGo(err)
	return err
}

// remove deletes the open file. Windows refuses while it runs as a program.
func (h *heldFile) remove() error {
	gone := byte(1)
	err := windows.SetFileInformationByHandle(windows.Handle(h.file.Fd()), windows.FileDispositionInfo, &gone, 1)
	h.letGo(err)
	return err
}

// letGo closes the file after a success, because it takes effect then and the
// new place is read by its name.
func (h *heldFile) letGo(err error) {
	if err == nil {
		h.close()
	}
}
