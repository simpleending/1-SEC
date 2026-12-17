package aiengine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/1sec-project/1sec/internal/core"
	"golang.org/x/sys/windows"
)

// This test gets a dedicated new private state root, not an installed
// ticket. RestrictPrivatePath only sets a DACL; this lock fixture creates
// its two files with the current token owner and exact protected DAC at
// creation. Neither the production predicate nor any existing file is
// relaxed if the host cannot supply that descriptor.
func exampleRouterLockTicket(t *testing.T, a openRouterSmokeApproval) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		t.Fatal("fixture-root-protection")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		t.Fatal("fixture-current-owner-unavailable")
	}
	owner := user.User.Sid
	sid := owner.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)")
	if err != nil {
		t.Fatal("fixture-private-descriptor-unavailable")
	}
	createRouterLockFixtureFile(t, filepath.Join(dir, a.ID+".ticket"), openRouterTicketBytes(a), owner, descriptor)
	budget := routerFixtureBudget(a.ApprovedAt.Add(time.Minute), a.BudgetID)
	createRouterLockFixtureFile(t, filepath.Join(dir, openRouterBudgetName), budget.bytes(), owner, descriptor)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("fixture-root-open")
	}
	t.Cleanup(func() { _ = root.Close() })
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
