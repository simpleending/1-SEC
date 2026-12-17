package fleetoutbox

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func newRetirementJournalFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal("fixture token identity unavailable")
	}
	sid := token.User.Sid.String()
	dir := filepath.Join(t.TempDir(), "private")
	dirPath, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal("disposable fixture path conversion")
	}
	attrs := func(flags string) windows.SecurityAttributes {
		desc, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")(A;" + flags + ";FA;;;SY)")
		if err != nil {
			t.Fatal("disposable exact owner/ACL descriptor")
		}
		return windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: desc}
	}
	dacl := attrs("OICI")
	if windows.CreateDirectory(dirPath, &dacl) != nil {
		t.Fatal("create new disposable protected directory")
	}
	if data == nil {
		return dir
	}
	path := filepath.Join(dir, name)
	winPath, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal("disposable leaf path conversion")
	}
	leafACL := attrs("")
	h, err := windows.CreateFile(winPath, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &leafACL,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal("create new disposable protected leaf")
	}
	file := os.NewFile(uintptr(h), path)
	if file == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("open disposable record handle")
	}
	if n, err := file.Write(data); err != nil || n != len(data) {
		_ = file.Close()
		t.Fatal("write disposable pending record")
	}
	synced, closed := file.Sync(), file.Close()
	if synced != nil || closed != nil {
		t.Fatal("persist disposable pending record")
	}
	return dir
}
