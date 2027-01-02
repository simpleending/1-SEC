package collect

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"strconv"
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
	// After a restart of the log service the reader goes on behind its last record.
	first := func(l *eventLog, most int) (numbers []int64) {
		defer l.close()
		if err := l.read(func(record string) bool {
			number, _ := strconv.ParseInt(recordNumber.FindStringSubmatch(record)[1], 10, 64)
			numbers = append(numbers, number)
			return len(numbers) < most
		}); err != nil {
			t.Fatal(err)
		}
		return numbers
	}
	oldest, err := openEventLog("Application", "*", evtFromOldest)
	if err != nil {
		t.Fatal(err)
	}
	if three := first(oldest, 3); len(three) == 3 {
		again, err := reopenEventLog("Application", "*", three[1])
		if err != nil {
			t.Fatal(err)
		}
		if next := first(again, 1); len(next) != 1 || next[0] != three[2] {
			t.Errorf("went on at record %d, want %d", next, three[2])
		}
	}
	// An interruption before the first new record must not bring the old ones.
	newest := newestRecord("Application")
	if newest <= 0 {
		t.Fatalf("the log has records, but its newest one is %d", newest)
	}
	for _, start := range []int64{newest, newestRecord("1SEC-no-such-log")} {
		again, err := reopenEventLog("Application", "*", start)
		if err != nil {
			t.Fatal(err)
		}
		for _, number := range first(again, 1) {
			if number <= newest {
				t.Errorf("record %d was read again, the newest was %d", number, newest)
			}
		}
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
