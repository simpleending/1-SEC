package runtime

import (
	"context"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// runningProcesses also tells the start time of a program that still runs.
type runningProcesses struct{ *fakeProcesses }

func (r runningProcesses) created(pid uint32) time.Time {
	for _, e := range r.entries {
		if e.pid == pid {
			return e.started
		}
	}
	return time.Time{}
}

// Every start gives one event, whether a poll or the record comes first, and
// whether the program still runs when the record is read.
func TestRecordsOfWindowsAndPollsCountEachStartOnce(t *testing.T) {
	records := make(chan core.StartRecord)
	states := make(chan string)
	core.FollowStartRecords = func(ctx context.Context, each func(core.StartRecord), state func(string)) {
		for {
			select {
			case r := <-records:
				each(r)
			case reason := <-states:
				state(reason)
			case <-ctx.Done():
				return
			}
			states <- "" // done
		}
	}
	defer func() { core.FollowStartRecords = nil }()
	if cfg, err := parseProcessSettings(map[string]any{"process_monitor": true}); err != nil || !cfg.kernel || cfg.perMin != maxProcessEventsMinute {
		t.Fatalf("the records are not read by default: %+v %v", cfg, err)
	}
	if cfg, err := parseProcessSettings(map[string]any{"process_monitor": true, "kernel_process_events": false}); err != nil || cfg.kernel {
		t.Fatalf("the records cannot be switched off: %+v %v", cfg, err)
	}

	source := &fakeProcesses{entries: []processEntry{{50, 1, at(1), "explorer"}}, details: map[uint32]processDetail{}}
	s, events := fakeSensor(t, source, 1000)
	s.source = runningProcesses{source}
	w := &Watcher{processes: s}
	s.status.Kernel = &KernelProcessStatus{State: "starting"}
	s.caught = make(chan caughtStart, 16)
	s.polled = newPolledStarts()
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); s.watchRecords(ctx) }()
	tell := func(reason string) { states <- reason; <-states }
	record := func(pid uint32, when time.Time, path, line string) {
		t.Helper()
		records <- core.StartRecord{PID: pid, Parent: 50, At: when, Path: path, ParentPath: `C:\Windows\explorer.exe`, CommandLine: line, User: "anna"}
		<-states
		for len(s.caught) > 0 {
			s.inspect(<-s.caught)
		}
	}
	expect := func(n int, what string) *core.SecurityEvent {
		t.Helper()
		if len(*events) != n {
			t.Fatalf("%s: %d events, want %d", what, len(*events), n)
		}
		return (*events)[n-1]
	}

	tell(core.StartRecordsOff)
	if status := w.ProcessMonitorStatus(); status.ShortPrograms || status.State != "observed" || status.Kernel.Reason != core.StartRecordsOff || core.StartRecordTaken(at(30)) {
		t.Errorf("without records: %+v %+v", status, status.Kernel)
	}
	tell("")
	if status := w.ProcessMonitorStatus(); !status.ShortPrograms || !core.StartRecordTaken(at(30)) || core.StartRecordTaken(at(20)) {
		t.Errorf("with records: %+v", status)
	}

	// It ended long before anybody looked.
	record(60, at(31), `C:\Windows\System32\whoami.exe`, "whoami /all")
	e := expect(1, "a short program")
	for key, want := range map[string]string{"process_name": "whoami", "command_line": "whoami /all", "executable_path": `C:\Windows\System32\whoami.exe`, "parent_process": "explorer", "user": "anna"} {
		if got := getStringDetail(e, key); got != want {
			t.Errorf("%s is %q, want %q", key, got, want)
		}
	}
	// The same number and name again at once is another start.
	record(60, at(31).Add(200*time.Millisecond), `C:\Windows\System32\whoami.exe`, "whoami /all")
	expect(2, "the number was used again")

	// The poll is first, and the program still runs when the record comes.
	source.entries = append(source.entries, processEntry{70, 50, at(32), "notepad"})
	source.details[70] = processDetail{path: `C:\Windows\notepad.exe`, commandLine: "notepad a.txt"}
	s.poll(ctx)
	expect(3, "a poll")
	record(70, at(32).Add(20*time.Millisecond), `C:\Windows\notepad.exe`, "notepad a.txt")
	expect(3, "the record of a program that a poll told")

	// The poll is first, and the program ended before the record was read.
	source.entries = append(source.entries[:2:2], processEntry{80, 50, at(33), "certutil"})
	source.details[80] = processDetail{path: `C:\Windows\System32\certutil.exe`, commandLine: "certutil"}
	s.poll(ctx)
	expect(4, "a poll")
	source.entries = source.entries[:2]
	s.poll(ctx)
	record(80, at(33).Add(20*time.Millisecond), `C:\Windows\System32\CertUtil.exe`, "certutil")
	expect(4, "the late record of a program that a poll told")
	record(80, at(33).Add(30*time.Millisecond), `C:\Windows\System32\certutil.exe`, "certutil")
	expect(5, "a second start with the same number")

	// The record is first, and the polls find the program running.
	source.entries = append(source.entries, processEntry{90, 50, at(34), "ping"})
	record(90, at(34).Add(20*time.Millisecond), `C:\Windows\System32\PING.EXE`, "ping")
	s.poll(ctx)
	s.poll(ctx)
	if e := expect(6, "a program that the record told"); getStringDetail(e, "process_start_time") != "2026-12-24T08:00:34Z" {
		t.Errorf("the exact start time was not read: %v", e.Details["process_start_time"])
	}

	// The poll finds a program that ends before it can be read. Its record tells all.
	source.entries = append(source.entries, processEntry{100, 50, at(35), "whoami"})
	s.poll(ctx)
	expect(6, "a program that a poll could not read")
	source.entries = source.entries[:len(source.entries)-1]
	record(100, at(35).Add(20*time.Millisecond), `C:\Windows\System32\whoami.exe`, "whoami /groups")
	if e := expect(7, "the record of a program that a poll could not read"); getStringDetail(e, "command_line") != "whoami /groups" {
		t.Errorf("the command is missing: %v", e.Details)
	}
	// A program that stays and cannot be read is told once, also without a record.
	source.entries = append(source.entries, processEntry{110, 50, at(36), "guarded"})
	s.poll(ctx)
	expect(7, "the first poll")
	s.poll(ctx)
	expect(8, "the second poll")
	s.poll(ctx)
	expect(8, "the third poll")

	tell(core.StartRecordsBroken)
	if !core.StartRecordTaken(at(35)) {
		t.Error("after an interruption another part would tell the same starts again")
	}
	tell("")
	if status := w.ProcessMonitorStatus(); status.State != "degraded" || !status.ShortPrograms {
		t.Errorf("after a gap: %+v", status)
	}
	stop()
	<-ended
	if core.StartRecordTaken(at(40)) {
		t.Error("a stopped check still keeps the records from others")
	}
}
