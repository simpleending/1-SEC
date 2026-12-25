package core

import "golang.org/x/sys/windows"

func runsAsAdministrator() bool { return windows.GetCurrentProcessToken().IsElevated() }

// restrictToAdministrators keeps programs without administrator rights out,
// also those of the same person.
func restrictToAdministrators(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;BA)(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
