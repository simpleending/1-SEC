package collect

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"testing"

	"golang.org/x/sys/windows"
)

// The Security log needs an administrator, so the reading itself is checked on
// a log that everybody may read. Nothing is written.
func TestWindowsLogReading(t *testing.T) {
	log, err := openEventLog("Application", "*", evtFromOldest)
	if err != nil {
		t.Skip("no Application log here:", err)
	}
	defer log.close()
	read := 0
	if err := log.read(func(record string) bool {
		var w windowsEvent
		if err := xml.Unmarshal([]byte(record), &w); err != nil || w.System.Computer == "" {
			t.Errorf("unreadable record: %v", err)
		}
		read++
		return read < 200
	}); err != nil {
		t.Fatal(err)
	}
	if read == 0 {
		t.Skip("the log is empty")
	}
	// Nothing new: the end of the list is no error.
	future, err := openEventLog("Application", signInQuery, evtFutureEvents)
	if err != nil {
		t.Fatal(err)
	}
	defer future.close()
	if err := future.read(func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := openEventLog("1SEC-no-such-log", "*", evtFutureEvents); err == nil {
		t.Error("a missing log was opened")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if err := WindowsSignInsProblem(); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("without administrator rights: %v", err)
		}
	}
}
