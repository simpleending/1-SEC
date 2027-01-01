package collect

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// A find of Defender waits for what became of it. A crash in that time must not
// lose it, and a log in which something always waits must still move on.
func TestACrashLosesNoRecordThatWaits(t *testing.T) {
	now, dir, sink := time.Now(), t.TempDir(), &eventSink{}
	log := &fakeLog{enabled: true, first: 1, records: []string{windowsXML(defenderLog, defenderName, 5000, 1, now)}}
	start := func() (*WindowsEventsCollector, *followedLog) {
		c := NewWindowsEventsCollector([]string{"defender"}, "")
		c.logs, c.publish, c.now = &fakeLogs{logs: map[string]*fakeLog{defenderLog: log}}, sink.publish, func() time.Time { return now }
		c.useCheckpointDir(dir)
		c.parser = newWindowsParser("windows", []string{"defender"})
		c.loadPositions(zerolog.Nop())
		c.openLogs(zerolog.Nop())
		c.savePositions(zerolog.Nop())
		return c, c.followed[slices.IndexFunc(c.followed, func(f *followedLog) bool { return f.name == defenderLog })]
	}
	turn := func(c *WindowsEventsCollector, f *followedLog) {
		now = now.Add(2 * time.Second)
		c.readLog(context.Background(), f, zerolog.Nop())
		c.advance(f, zerolog.Nop())
		c.pass(context.Background(), c.parser.flush(now, false, c.count), nil)
		c.savePositions(zerolog.Nop())
	}
	find := func(name string) {
		log.records = append(log.records, windowsXML(defenderLog, defenderName, 1116, int64(len(log.records)+1), now, "Detection ID", "{"+name+"}",
			"Threat Name", name, "Severity ID", "5", "Severity Name", "Severe", "Path", `file:_C:\a\b.txt`))
	}
	c, f := start()
	find("Test:A")
	turn(c, f)
	if len(sink.events) != 0 {
		t.Fatalf("it did not wait: %v", sink.events)
	}
	c, f = start() // the process ended without a word
	for range 20 {
		turn(c, f)
	}
	if len(sink.events) != 1 {
		t.Fatalf("after the crash: %d events", len(sink.events))
	}
	if f.saved != f.position {
		t.Errorf("nothing waits, but the saved place is %d of %d", f.saved, f.position)
	}
	for n := range 200 {
		find("Test:" + strings.Repeat("B", n+1))
		turn(c, f)
	}
	if behind := f.position - f.saved; behind <= 0 || behind > 40 {
		t.Errorf("the saved place is %d records behind", behind)
	}
}
