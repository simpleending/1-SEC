package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// fakeLogs stands in for the logs of Windows, so that rights, gaps and failures
// can be tested without changing a computer.
type fakeLogs struct {
	mu       sync.Mutex
	logs     map[string]*fakeLog
	silent   []string
	auditErr error
}

type fakeLog struct {
	enabled bool
	first   int64 // number of records[0]
	records []string
	err     error // from info
	readErr error // once
}

func (l *fakeLog) newest() int64 { return l.first + int64(len(l.records)) - 1 }

func (f *fakeLogs) info(log string) (windowsLogInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.logs[log]
	if l == nil {
		return windowsLogInfo{}, errNoSuchLog
	}
	if l.err != nil || len(l.records) == 0 {
		return windowsLogInfo{enabled: l.enabled}, l.err
	}
	return windowsLogInfo{enabled: l.enabled, oldest: l.first, newest: l.newest()}, nil
}

func (f *fakeLogs) open(log, _ string, from int64) (windowsLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &fakeReader{f, f.logs[log], from}, nil
}

func (f *fakeLogs) wait(ctx context.Context, _ []windowsLog) {
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Millisecond):
	}
}

func (f *fakeLogs) unaudited([]string) ([]string, error) { return f.silent, f.auditErr }

func (f *fakeLogs) change(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

type fakeReader struct {
	all *fakeLogs
	log *fakeLog
	at  int64
}

func (r *fakeReader) close() {}

func (r *fakeReader) read(limit int, each func(string) bool) (bool, error) {
	for range limit {
		r.all.mu.Lock()
		err := r.log.readErr
		r.log.readErr = nil
		next, text := max(r.at+1, r.log.first), ""
		waiting := next <= r.log.newest()
		if waiting && err == nil {
			text = r.log.records[next-r.log.first]
		}
		r.all.mu.Unlock()
		if err != nil || !waiting {
			return false, err
		}
		r.at = next
		if !each(text) {
			return false, nil
		}
	}
	return true, nil
}

// windowsXML writes a record as Windows does.
func windowsXML(log, provider string, id int, number int64, at time.Time, fields ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='%s'/><EventID>%d</EventID><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID><Execution ProcessID='4321' ThreadID='8'/><Channel>%s</Channel><Computer>PC1.example.test</Computer><Security UserID='S-1-5-21-1-2-3-1001'/></System><EventData>`,
		provider, id, at.UTC().Format(time.RFC3339Nano), number, log)
	for i := 0; i+1 < len(fields); i += 2 {
		fmt.Fprintf(&b, "<Data Name='%s'>%s</Data>", fields[i], xmlText(fields[i+1]))
	}
	b.WriteString("</EventData></Event>")
	return b.String()
}

func xmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\n", "&#xA;").Replace(s)
}

func newService(number int64, name string) string {
	return windowsXML(systemLog, "Service Control Manager", 7045, number, time.Now(), "ServiceName", name, "ImagePath", `C:\Program Files\A\`+name+`.exe`,
		"ServiceType", "user mode service", "StartType", "auto start", "AccountName", "LocalSystem")
}

type eventSink struct {
	mu     sync.Mutex
	events []*core.SecurityEvent
	refuse int
}

func (s *eventSink) publish(event *core.SecurityEvent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuse > 0 {
		s.refuse--
		return false
	}
	s.events = append(s.events, event)
	return true
}

func (s *eventSink) names() (names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, event := range s.events {
		if name, ok := event.Details["name"].(string); ok {
			names = append(names, name)
		}
	}
	return names
}

func startFake(t *testing.T, logs *fakeLogs, sink *eventSink, dir string, groups ...string) *WindowsEventsCollector {
	t.Helper()
	c := NewWindowsEventsCollector(groups, "")
	c.logs, c.publish = logs, sink.publish
	c.useCheckpointDir(dir)
	if err := c.Start(context.Background(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	return c
}

func TestWindowsEventsKeepTheirPlace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	log := &fakeLog{enabled: true, first: 10, records: []string{newService(10, "before")}}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log, securityLog: {enabled: true}}}
	sink := &eventSink{}
	c := startFake(t, logs, sink, dir, "services")
	logs.change(func() { log.records = append(log.records, newService(11, "first")) })
	eventually(t, "the first service", func() bool { return len(sink.names()) == 1 })
	_ = c.Stop()

	logs.change(func() { log.records = append(log.records, newService(12, "while-stopped")) })
	c = startFake(t, logs, sink, dir, "services")
	eventually(t, "the service made while the engine was stopped", func() bool { return len(sink.names()) == 2 })
	if got := sink.names(); !slices.Equal(got, []string{"first", "while-stopped"}) {
		t.Fatalf("got %v", got)
	}
	if at := slices.IndexFunc(c.Status().Logs, func(s WindowsLogStatus) bool { return s.Gaps > 0 }); at >= 0 {
		t.Fatalf("a gap where nothing is missing: %+v", c.Status().Logs[at])
	}
}

// steps runs the turns of a collector without waiting for the clock.
type steps struct {
	c    *WindowsEventsCollector
	f    *followedLog
	now  time.Time
	sink *eventSink
}

func newSteps(t *testing.T, logs windowsLogs, dir string) *steps {
	t.Helper()
	s := &steps{c: NewWindowsEventsCollector([]string{"services"}, ""), now: time.Now(), sink: &eventSink{}}
	s.c.logs, s.c.publish, s.c.now = logs, s.sink.publish, func() time.Time { return s.now }
	s.c.useCheckpointDir(dir)
	s.c.parser = newWindowsParser("windows", []string{"services"})
	s.c.loadPositions(zerolog.Nop())
	s.c.openLogs(zerolog.Nop())
	s.f = s.c.followed[slices.IndexFunc(s.c.followed, func(f *followedLog) bool { return f.name == systemLog })]
	return s
}

func (s *steps) turn() {
	s.now = s.now.Add(windowsMarkEvery + time.Second)
	s.c.readLog(context.Background(), s.f, zerolog.Nop())
	s.c.advance(s.f, zerolog.Nop())
	s.c.openLogs(zerolog.Nop())
	s.c.savePositions(zerolog.Nop())
}

func (s *steps) changes() (out []string) {
	for _, e := range s.sink.events {
		if e.Type == "protection_change" {
			out = append(out, e.Details["change"].(string))
		}
	}
	return out
}

func TestWindowsLogTurnedOffWhileReading(t *testing.T) {
	dir := t.TempDir()
	log := &fakeLog{enabled: true, first: 500, records: []string{newService(500, "before")}}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log, securityLog: {enabled: true}}}
	s := newSteps(t, logs, dir)
	log.records = append(log.records, newService(501, "one"))
	s.turn()
	s.turn()
	log.enabled = false
	for range 10 {
		s.turn()
	}
	if got := statusOf(s.c, systemLog); got.State != "turned_off" || got.Gaps != 0 || s.f.position != 501 {
		t.Errorf("turned off: %+v at %d", got, s.f.position)
	}
	if got := s.changes(); len(got) != 1 || !strings.Contains(got[0], "System") {
		t.Errorf("told: %q", got)
	}
	log.enabled = true
	log.records = append(log.records, newService(502, "two"))
	s = newSteps(t, logs, dir)
	s.turn()
	if got := s.sink.names(); !slices.Equal(got, []string{"two"}) || statusOf(s.c, systemLog).Gaps != 0 {
		t.Errorf("after a restart: %v, %+v", got, statusOf(s.c, systemLog))
	}
	// It was off before the engine looked: the status says so, and that is all.
	log.enabled = false
	s = newSteps(t, logs, dir)
	s.turn()
	if got := s.changes(); len(got) != 0 {
		t.Errorf("told about a log that was off at the start: %q", got)
	}
}

func TestOverwrittenWhileReading(t *testing.T) {
	log := &fakeLog{enabled: true, first: 1, records: []string{newService(1, "before")}}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log, securityLog: {enabled: true}}}
	s := newSteps(t, logs, t.TempDir())
	s.turn()
	// 2 to 5000 came and were overwritten before a turn read them.
	log.first, log.records = 5001, []string{newService(5001, "late")}
	s.turn()
	s.turn()
	if got := statusOf(s.c, systemLog); got.Gaps != 1 || got.Missing != 4999 {
		t.Errorf("status %+v", got)
	}
	// A log that turns over quickly, but was read in time, misses nothing.
	for n := int64(5002); n < 5030; n++ {
		log.first, log.records = n, []string{newService(n, "a"+fmt.Sprint(n))}
		s.c.readLog(context.Background(), s.f, zerolog.Nop())
	}
	s.turn()
	if got := statusOf(s.c, systemLog); got.Gaps != 1 || len(s.sink.names()) != 29 {
		t.Errorf("read in time: %+v, %d services", got, len(s.sink.names()))
	}
}

// Windows goes on with the old numbers after a log was cleared.
func TestClearedLogIsToldOnce(t *testing.T) {
	dir := t.TempDir()
	log := &fakeLog{enabled: true, first: 500, records: []string{newService(500, "before")}}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log, securityLog: {enabled: true}}}
	s := newSteps(t, logs, dir)
	s.turn()
	log.first, log.records = 501, nil
	s.turn()
	s.turn()
	s.turn()
	if got := statusOf(s.c, systemLog); got.Gaps != 1 || s.f.position != 500 {
		t.Errorf("cleared: %+v at %d", got, s.f.position)
	}
	log.records = []string{newService(501, "after")}
	s.turn()
	s = newSteps(t, logs, dir)
	s.turn()
	if got := statusOf(s.c, systemLog); got.Gaps != 0 || len(s.sink.names()) != 0 {
		t.Errorf("after a restart: %+v, %v", got, s.sink.names())
	}
}

func statusOf(c *WindowsEventsCollector, log string) WindowsLogStatus {
	for _, s := range c.Status().Logs {
		if s.Log == log {
			return s
		}
	}
	return WindowsLogStatus{}
}

func TestWindowsEventsNoticeMissingRecords(t *testing.T) {
	for name, test := range map[string]struct {
		change  func(*fakeLog)
		missing uint64
	}{
		"overwritten":            {func(l *fakeLog) { l.first, l.records = 51, []string{newService(51, "after")} }, 40},
		"cleared":                {func(l *fakeLog) { l.first, l.records = 1, []string{newService(1, "after")} }, 0},
		"cleared, numbers go on": {func(l *fakeLog) { l.first, l.records = 13, []string{newService(13, "after")} }, 2},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := &fakeLog{enabled: true, first: 10, records: []string{newService(10, "before")}}
			logs, sink := &fakeLogs{logs: map[string]*fakeLog{systemLog: log}}, &eventSink{}
			_ = startFake(t, logs, sink, dir, "services").Stop()
			logs.change(func() { test.change(log) })
			c := startFake(t, logs, sink, dir, "services")
			eventually(t, "the record after the gap", func() bool { return len(sink.names()) == 1 })
			if s := statusOf(c, systemLog); s.Gaps != 1 || s.Missing != test.missing || s.LastGap == "" {
				t.Fatalf("status %+v", s)
			}
		})
	}
	t.Run("cleared while running", func(t *testing.T) {
		log := &fakeLog{enabled: true, first: 10, records: []string{newService(10, "before")}}
		logs, sink := &fakeLogs{logs: map[string]*fakeLog{systemLog: log}}, &eventSink{}
		c := startFake(t, logs, sink, t.TempDir(), "services")
		logs.change(func() { log.records = append(log.records, newService(11, "one")) })
		eventually(t, "the first record", func() bool { return len(sink.names()) == 1 })
		f := c.followed[slices.IndexFunc(c.followed, func(f *followedLog) bool { return f.name == systemLog })]
		_ = c.Stop()
		logs.change(func() { log.first, log.records = 1, []string{newService(1, "after")} })
		f.marked = time.Time{}
		f.open = &fakeReader{logs, log, 0}
		c.advance(f, zerolog.Nop())
		if s := statusOf(c, systemLog); s.Gaps != 1 || f.position != 1 {
			t.Fatalf("status %+v at %d", s, f.position)
		}
	})
}

func TestWindowsEventsSayWhatCannotBeRead(t *testing.T) {
	logs := &fakeLogs{silent: []string{"processes"}, logs: map[string]*fakeLog{
		securityLog: {enabled: true, err: fmt.Errorf("denied: %w", fs.ErrPermission)}, taskLog: {}, defenderLog: {err: errors.New("the service is not running")}, systemLog: {enabled: true}}}
	c := startFake(t, logs, &eventSink{}, t.TempDir(), "processes", "tasks", "defender", "sysmon", "services")
	for log, want := range map[string]string{securityLog: "no_rights", taskLog: "turned_off", defenderLog: "failed", sysmonLog: "not_installed", systemLog: "reading"} {
		if s := statusOf(c, log); s.State != want || want != "reading" && s.Detail == "" {
			t.Errorf("%s is %+v, not %s", log, s, want)
		}
	}
	if s := c.Status(); !slices.Equal(s.NotAudited, []string{"processes"}) || !s.AuditingKnown {
		t.Errorf("auditing: %+v", s)
	}
	// The right is given later: reading starts without a restart.
	logs.change(func() { logs.logs[securityLog].err = nil })
	_ = c.Stop()
	for _, f := range c.followed {
		f.retry = time.Time{}
	}
	c.openLogs(zerolog.Nop())
	if s := statusOf(c, securityLog); s.State != "reading" {
		t.Errorf("after the right was given: %+v", s)
	}
	logs.auditErr = fs.ErrPermission
	if c.readAuditing(); c.Status().AuditingKnown {
		t.Error("unknown auditing is shown as known")
	}
}

func TestWindowsEventsLoseNothingOnFailures(t *testing.T) {
	log := &fakeLog{enabled: true}
	logs, sink := &fakeLogs{logs: map[string]*fakeLog{systemLog: log}}, &eventSink{refuse: 1}
	c := startFake(t, logs, sink, t.TempDir(), "services")
	logs.change(func() {
		log.first = 1
		log.records = []string{newService(1, "one"), "", "<Event><System>", newService(4, "two")}
	})
	eventually(t, "both services", func() bool { return len(sink.names()) == 2 })
	logs.change(func() {
		log.readErr = errors.New("the log service restarted")
		log.records = append(log.records, newService(5, "three"))
	})
	eventually(t, "the service after the interruption", func() bool { return len(sink.names()) == 3 })
	if s := statusOf(c, systemLog); s.Unreadable != 2 || s.Records != 5 || s.Events != 3 {
		t.Errorf("status %+v", s)
	}
}

func TestWindowsBacklogIsBounded(t *testing.T) {
	c := NewWindowsEventsCollector([]string{"services"}, "")
	f := c.followed[0]
	f.position = 5
	if at := c.startAt(f, windowsLogInfo{true, 1, maxWindowsBacklog + 105}, zerolog.Nop()); at != 105 || f.status.Skipped != 100 || f.status.Gaps != 0 {
		t.Errorf("starts at %d, %+v", at, f.status)
	}
}

func TestWindowsQueryNamesEveryRecord(t *testing.T) {
	all := append(slices.Clone(core.WindowsEventGroups), core.WindowsEventExtraGroups...)
	for _, group := range all {
		if !slices.ContainsFunc(windowsSources, func(s struct {
			group, log string
			ids        []int
		}) bool {
			return s.group == group
		}) {
			t.Errorf("the group %s reads nothing", group)
		}
	}
	query := windowsQuery(securityLog, all)
	for _, s := range windowsSources {
		if s.log != securityLog {
			continue
		}
		for _, id := range s.ids {
			if !strings.Contains(query, fmt.Sprintf("EventID=%d", id)) {
				t.Errorf("%d is not asked for", id)
			}
		}
	}
	for part := range strings.SplitSeq(query, "<Select") {
		if strings.Count(part, "EventID=") > 20 {
			t.Error("Windows refuses more than about twenty conditions in one selection")
		}
	}
}

func TestStopKeepsARecordThatWasNotPassedOn(t *testing.T) {
	log := &fakeLog{enabled: true, first: 1, records: []string{newService(1, "one")}}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log}}
	c := NewWindowsEventsCollector([]string{"services"}, "")
	c.logs, c.publish, c.parser = logs, func(*core.SecurityEvent) bool { return false }, newWindowsParser("windows", []string{"services"})
	f := c.followed[slices.IndexFunc(c.followed, func(f *followedLog) bool { return f.name == systemLog })]
	f.open, f.position, f.mark = &fakeReader{logs, log, 0}, 0, 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.readLog(ctx, f, zerolog.Nop())
	if c.advance(f, zerolog.Nop()); f.position != 0 {
		t.Fatalf("the place moved to %d past a record that was not passed on", f.position)
	}
}
