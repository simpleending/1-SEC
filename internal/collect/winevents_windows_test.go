package collect

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"regexp"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// kindOfRecord finds the provider and the number, also in a damaged record.
var kindOfRecord = regexp.MustCompile(`<Provider\s[^>]{0,200}|<EventID[^<]{0,80}`)

// This reads logs of the computer that runs the test, and changes nothing. It
// prints no content, because the records belong to somebody.
func TestRealWindowsLogsCanBeRead(t *testing.T) {
	logs := systemWindowsLogs()
	if _, err := logs.info("1SEC-No-Such-Log/Operational"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing log gives %v", err)
	}
	busy := []string{"Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-Ntfs/Operational"}
	for _, log := range append([]string{"Application", systemLog, powershellLog, defenderLog, rdpLog, securityLog}, busy...) {
		info, err := logs.info(log)
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) || err == nil && (!info.enabled || info.newest == 0) {
			t.Logf("%s cannot be read here: %v %+v", log, err, info)
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", log, err)
			continue
		}
		query := `<QueryList><Query Id="0" Path="` + log + `"><Select Path="` + log + `">*</Select></Query></QueryList>`
		from := max(info.oldest-1, info.newest-1000)
		if from == 0 {
			from = fromOldest
		}
		open, err := logs.open(log, query, from)
		if err != nil {
			t.Errorf("%s: %v", log, err)
			continue
		}
		records, unreadable, first, last := 0, 0, int64(0), int64(0)
		notUnderstood := func(text string) {
			unreadable++
			t.Logf("%s: not understood: %q, %v", log, kindOfRecord.FindAllString(text, 2), xml.Unmarshal([]byte(text), new(windowsEvent)))
		}
		read := func(text string) bool {
			records++
			r := decodeWindowsRecord(text)
			if r == nil {
				notUnderstood(text)
				return true
			}
			if last = r.number; first == 0 {
				first = r.number
			}
			if r.event.System.Channel != log || r.at.IsZero() {
				notUnderstood(text)
			}
			return true
		}
		for more := true; more && err == nil && records < 20000; {
			more, err = open.read(windowsTurn, read)
		}
		open.close()
		if err != nil || records == 0 || unreadable > 0 || first <= from || last < info.newest || first > from+1 && first != info.oldest && from != fromOldest {
			t.Errorf("%s: %+v: %d records after %d, from %d to %d, %d not understood, %v", log, info, records, from, first, last, unreadable, err)
		}
	}
	// The queries for the real groups must be accepted by Windows.
	groups := core.CollectorConfig{Type: "windows_events"}.WindowsGroups()
	for _, log := range []string{systemLog, powershellLog, defenderLog, rdpLog} {
		if info, err := logs.info(log); err != nil || !info.enabled {
			continue
		}
		open, err := logs.open(log, windowsQuery(log, groups), fromNewest)
		if err != nil {
			t.Errorf("the query for %s is refused: %v", log, err)
			continue
		}
		open.close()
	}
	if silent, err := logs.unaudited(groups); err != nil && !errors.Is(err, fs.ErrPermission) {
		t.Errorf("auditing: %v %v", silent, err)
	}
}

// TestLocalRecordsInNumbers counts what the rules say about the records of this
// computer. Run it with -v to see how quiet they are on ordinary work.
func TestLocalRecordsInNumbers(t *testing.T) {
	logs := systemWindowsLogs()
	parser := newWindowsParser("windows", core.CollectorConfig{Type: "windows_events"}.WindowsGroups())
	var status WindowsLogStatus
	for _, log := range []string{systemLog, powershellLog, defenderLog, rdpLog} {
		info, err := logs.info(log)
		if err != nil || !info.enabled || info.newest == 0 {
			continue
		}
		open, err := logs.open(log, windowsQuery(log, core.WindowsEventGroups), fromOldest)
		if err != nil {
			t.Fatal(err)
		}
		count, records := map[string]int{}, 0
		for more := true; more && records < 20000; {
			more, err = open.read(windowsTurn, func(text string) bool {
				records++
				if r := decodeWindowsRecord(text); r == nil {
					count["unreadable"]++
				} else {
					for _, event := range parser.parse(r, r.at, &status, func(change func()) { change() }) {
						kind := event.Type
						if rule, _ := event.Details["script_rule"].(string); rule != "" {
							kind += " " + rule
						}
						count[kind]++
					}
				}
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		open.close()
		t.Logf("%s: %d records, %v", log, records, count)
	}
}

// Windows refuses to give the next record of a live subscription when none
// waits. Asking again and again must not look like a broken log.
func TestQuietLogStaysOpen(t *testing.T) {
	logs := systemWindowsLogs()
	info, err := logs.info("Application")
	if err != nil || info.newest == 0 {
		t.Skip("the Application log cannot be read here")
	}
	for _, from := range []int64{fromNewest, max(info.newest-70, 1)} {
		open, err := logs.open("Application", "*", from)
		if err != nil {
			t.Fatal(err)
		}
		records := 0
		for range 6 {
			for more := true; more; {
				if more, err = open.read(64, func(string) bool { records++; return true }); err != nil {
					t.Fatalf("from %d after %d records: %v", from, records, err)
				}
			}
		}
		open.close()
		if from > 0 && records == 0 && info.newest-info.oldest > 70 {
			t.Error("the waiting records were not read")
		}
	}
}
