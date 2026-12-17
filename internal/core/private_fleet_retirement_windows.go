package core

import (
	"os"

	"golang.org/x/sys/windows"
)

func openPrivateFleetRetireLeaf(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDWR, 0)
}

func privateFleetRetireOwner(file *os.File, _ os.FileInfo, directory bool) bool {
	handle := windows.Handle(file.Fd())
	var identity windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &identity) != nil ||
		identity.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		!directory && identity.NumberOfLinks != 1 {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	sid := user.User.Sid.String()
	flags := ""
	if directory {
		flags = "OICI"
	}
	wanted, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")(A;" + flags + ";FA;;;SY)")
	if err != nil {
		return false
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	return err == nil && actual != nil && wanted.String() != "" && actual.String() == wanted.String()
}
