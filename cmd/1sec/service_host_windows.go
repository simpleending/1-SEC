package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func isAdministrator() bool { return windows.GetCurrentProcessToken().IsElevated() }

func systemServiceOf(m *serviceManager) (systemService, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, err
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return nil, err
	}
	return windowsService{m: m, system: system, programs: programs, appData: data}, nil
}

func systemTool(name string) (string, error) {
	return "", fmt.Errorf("the program %s has no full path", name)
}

const systemToolPath = ""

// administratorsOnly gives a folder to administrators and the system.
const administratorsOnly = "O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// trustedOwner is true for the system, the administrators, the installer of
// Windows, and the administrator who runs this command.
func trustedOwner(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" { // TrustedInstaller
		return true
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && sid.Equals(user.User.Sid)
}

func securityOf(path string) (owner *windows.SID, acl *windows.ACL, err error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, err
	}
	if owner, _, err = sd.Owner(); err != nil {
		return nil, nil, err
	}
	acl, _, err = sd.DACL()
	return owner, acl, err
}

func notALink(path string, folder bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || info.IsDir() != folder {
		return fmt.Errorf("%s is a link or not what was expected", path)
	}
	return nil
}

// onlyAdministratorsChange looks at a program and its folder, or at a folder.
// Above them stand folders of Windows itself.
func onlyAdministratorsChange(path string) error {
	paths := []string{path}
	if info, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		paths = []string{filepath.Dir(path)}
	} else if err != nil {
		return err
	} else if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link", path)
	} else if !info.IsDir() {
		paths = append(paths, filepath.Dir(path))
	}
	const deleteChild = 0x0040 // FILE_DELETE_CHILD in WinNT.h
	const writes = windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | deleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	for _, here := range paths {
		owner, acl, err := securityOf(here)
		if err != nil {
			return err
		}
		if !trustedOwner(owner) || acl == nil {
			return fmt.Errorf("%s belongs to another account, which could change what Windows starts", here)
		}
		for n := uint32(0); n < uint32(acl.AceCount); n++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(acl, n, &ace); err != nil {
				return err
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Mask&writes == 0 {
				continue
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !trustedOwner((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
				return fmt.Errorf("other accounts can change %s, so it is not safe to start it as a service", here)
			}
		}
	}
	return nil
}

// closedFolder makes a folder for administrators and the system. Everybody can
// make folders in ProgramData, so one that is there may be a trap.
func closedFolder(path string) error {
	sd, err := windows.SecurityDescriptorFromString(administratorsOnly)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: sd}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	err = windows.CreateDirectory(name, &attributes)
	if err == nil || !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	if err := notALink(path, true); err != nil {
		return err
	}
	owner, _, err := securityOf(path)
	if err != nil {
		return err
	}
	if !trustedOwner(owner) {
		return fmt.Errorf("%s was made by another account. Look at it, delete it and try again", path)
	}
	return setAdministratorsOnly(path, sd)
}

func setAdministratorsOnly(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// openForRemoval gives administrators the files that the engine closed to all
// but the system. They own these files, so they may.
func openForRemoval(path string) error {
	sd, err := windows.SecurityDescriptorFromString(administratorsOnly)
	if err != nil {
		return err
	}
	return filepath.WalkDir(path, func(here string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return nil
		}
		return setAdministratorsOnly(here, sd)
	})
}
