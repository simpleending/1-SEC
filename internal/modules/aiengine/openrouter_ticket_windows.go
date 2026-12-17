package aiengine

import (
	"os"

	"golang.org/x/sys/windows"
)

func privateOpenRouterTicket(file *os.File, _ os.FileInfo) bool {
	return privateOpenRouterPath(file, "")
}

func privateOpenRouterRoot(file *os.File, info os.FileInfo) bool {
	return info.IsDir() && privateOpenRouterPath(file, "OICI")
}

func openOpenRouterLocalGrant(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}

func privateOpenRouterPath(file *os.File, flags string) bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	// Match the same owner+protected owner/SYSTEM ACL shape used by
	// core.RestrictPrivatePath; UNIX mode bits alone do not isolate this file.
	actual, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	return err == nil && exactOpenRouterWindowsDescriptor(actual, user.User.Sid.String(), flags)
}

func exactOpenRouterWindowsDescriptor(actual *windows.SECURITY_DESCRIPTOR, sid, flags string) bool {
	if actual == nil {
		return false
	}
	expected, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")(A;" + flags + ";FA;;;SY)")
	if err != nil {
		return false
	}
	want := expected.String()
	return want != "" && actual.String() == want
}

func lockOpenRouterTicket(file *os.File, bytes int64) (func(), error) {
	handle := windows.Handle(file.Fd())
	var start windows.Overlapped
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, uint32(bytes), 0, &start); err != nil {
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(handle, 0, uint32(bytes), 0, &start) }, nil
}
