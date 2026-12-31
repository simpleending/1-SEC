package ransomware

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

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
	var looks []string
	look := func() {
		start := time.Now()
		_, err := os.Stat(m.files[0].Dir)
		looks = append(looks, fmt.Sprintf("%q in %s, folder %v", inspectCanary(m.files[0]), time.Since(start), err))
		m.scan()
	}
	for range 3 {
		look()
	}
	if len(*got) != 0 {
		t.Fatal(*got, looks)
	}
	look()
	if len(*got) != 1 {
		_ = windows.CloseHandle(h)
		t.Fatalf("held for good: %v; failed looks %v; %s", *got, m.unopened, strings.Join(looks, "; "))
	}
	_ = windows.CloseHandle(h)
}
