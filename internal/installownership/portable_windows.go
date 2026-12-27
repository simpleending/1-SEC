//go:build windows

package installownership

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func portableUser() bool { return !windows.GetCurrentProcessToken().IsElevated() }

func ownerAndACL(path string) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

func portableOwner(path string, st os.FileInfo) bool {
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' {
		return false
	}
	drive, err := windows.UTF16PtrFromString(vol + "\\")
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !st.IsDir() && attrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	sd, err := ownerAndACL(path)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	// Reject shared write access, including permission to replace children.
	const deleteChild = 0x0040 // FILE_DELETE_CHILD in WinNT.h
	const writes = windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | deleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		if ace.Mask&writes == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user.User.Sid) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return false
		}
	}
	return true
}

func uniqueProgram(f *os.File) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1 && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func lockProgram(path string, exclusive bool) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	// Reserve one byte beyond the maximum program size. Windows byte locks
	// are mandatory, so locking program data could block the version probe.
	if err = windows.LockFileEx(h, flags, 0, 1, 0, &windows.Overlapped{OffsetHigh: 1}); err != nil {
		windows.CloseHandle(h)
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// Preserve Mark of the Web and reject an ACL change across replacement.
func preserveProgram(old, next *os.File, _ os.FileInfo) error {
	before, err := ownerAndACL(old.Name())
	if err != nil {
		return err
	}
	after, err := ownerAndACL(next.Name())
	if err != nil {
		return err
	}
	if before.String() == "" || before.String() != after.String() {
		return errPortable
	}
	const stream = ":Zone.Identifier"
	f, err := os.Open(old.Name() + stream)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return errPortable
	}
	return os.WriteFile(next.Name()+stream, data, 0600)
}

func moveProgram(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	// Never overwrite a pre-existing backup or a file created by another app.
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH)
}

// Windows cannot overwrite an active image. Rename it first and retain
// the old bytes for rollback until the new CLI has passed its version check.
func publishPortable(path, stage string) (string, func() error, error) {
	backup := stage + ".previous"
	if err := moveProgram(path, backup); err != nil {
		return "", nil, err
	}
	if err := moveProgram(stage, path); err != nil {
		if restore := moveProgram(backup, path); restore != nil {
			return "", nil, fmt.Errorf("keep the previous program at %q: %w", backup, errors.Join(err, restore))
		}
		return "", nil, err
	}
	restore := func() error {
		if err := moveProgram(path, stage); err != nil {
			return err
		}
		if err := moveProgram(backup, path); err != nil {
			return errors.Join(err, moveProgram(stage, path))
		}
		return nil
	}
	return backup, restore, nil
}

func syncProgramDir(string) error { return nil } // Moves above request write-through.
