package aiengine

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows can retain the auto-inherited flag when changing a DACL after
// creation. Create temporary fixtures with the exact required descriptor.
// No permission on an existing installation is changed.
func fixturePermissions(t *testing.T, flags string) (*windows.SID, *windows.SECURITY_DESCRIPTOR) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		t.Fatal("fixture-current-owner-unavailable")
	}
	owner := user.User.Sid
	sid := owner.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")(A;" + flags + ";FA;;;SY)")
	if err != nil {
		t.Fatal("fixture-private-descriptor-unavailable")
	}
	return owner, descriptor
}

func routerFixtureDirectory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "local")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	_, descriptor := fixturePermissions(t, "OICI")
	attrs := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	if err := windows.CreateDirectory(name, &attrs); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeRouterFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	// Some cases restage synthetic data in the same test directory.
	if _, err := os.Lstat(path); err == nil {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || !privateOpenRouterTicket(f, info) {
			t.Fatal("fixture-restage-requires-private-file")
		}
		if err := f.Truncate(0); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		return
	}
	owner, descriptor := fixturePermissions(t, "")
	createRouterLockFixtureFile(t, path, data, owner, descriptor)
}

func exampleRouterLockTicket(t *testing.T, a openRouterSmokeApproval) *os.Root {
	t.Helper()
	root, _ := exampleRouterTicket(t, a)
	return root
}

func createRouterLockFixtureFile(t *testing.T, path string, data []byte, owner *windows.SID, descriptor *windows.SECURITY_DESCRIPTOR) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal("fixture-name")
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &attrs,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal("fixture-create-new-private")
	}
	file := os.NewFile(uintptr(h), path)
	if file == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("fixture-owned-handle")
	}
	defer file.Close()
	actual, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || actual == nil {
		t.Fatal("fixture-descriptor-query")
	}
	current, _, err := actual.Owner()
	if err != nil || current == nil || !current.Equals(owner) {
		t.Fatal("fixture-owner-mismatch")
	}
	if !exactOpenRouterWindowsDescriptor(actual, owner.String(), "") {
		t.Fatal("fixture-private-dacl-not-exact")
	}
	if n, err := file.Write(data); err != nil || n != len(data) {
		t.Fatal("fixture-write-pending")
	}
	if err := file.Sync(); err != nil {
		t.Fatal("fixture-sync-pending")
	}
}
