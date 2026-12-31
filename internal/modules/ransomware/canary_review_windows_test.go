package ransomware

import (
	"testing"

	"golang.org/x/sys/windows"
)

// A program that only reads a canary without sharing it is no ransomware.
func TestCanaryHeldOpenForAMoment(t *testing.T) {
	m, got := reviewCanaries(t, t.TempDir())
	name, _ := windows.UTF16PtrFromString(m.files[0].Path)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// GitHub's Windows runners could open the file despite the exclusive handle.
	// A lock on its bytes stops the read there as well.
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1<<20, 0, new(windows.Overlapped)); err != nil {
		t.Fatal(err)
	}
	if change := inspectCanary(m.files[0]); change != canaryUnreadable {
		t.Fatalf("the held canary could be read: %q", change)
	}
	for range 3 {
		m.scan()
	}
	if len(*got) != 0 {
		t.Fatal(*got)
	}
	m.scan()
	if len(*got) != 1 {
		t.Fatal("held for good:", *got)
	}
}
