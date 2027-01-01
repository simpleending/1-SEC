package runtime

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func countTitle(cp *capturingPipeline, title string) (n int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Title == title {
			n++
		}
	}
	return n
}

func TestSystemdStartsServicesThroughAnOpenFile(t *testing.T) {
	const helper = "/proc/self/fd/16 --deserialize 10 --log-level info --log-target journal-or-kmsg"
	for _, c := range []struct {
		parent, command string
		want            int
	}{
		{"systemd", helper, 0},
		{"bash", helper, 1},
		{"", helper, 1},
		{"systemd", helper + " ; id", 1},
		{"systemd", "/proc/self/fd/16 --connect 203.0.113.9", 1},
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("collector:tetragon", "process_exec", core.SeverityInfo, "")
		e.Details = map[string]any{"process_name": "16", "executable_path": "/proc/self/fd/16", "command_line": c.command, "parent_process": c.parent}
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := countTitle(cp, "Transient Fileless Execution Path Detected"); got != c.want {
			t.Errorf("%s from %q: %d alerts", c.command, c.parent, got)
		}
		w.Stop()
	}
}

func TestABusyRuleOfAnotherToolDoesNotBuryTheRest(t *testing.T) {
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer w.Stop()
	send := func(severity core.Severity, rule, path string) int {
		e := core.NewSecurityEvent("collector:tetragon", "external_finding", severity, "")
		e.Details = map[string]any{"rule": rule, "reported_by": "tetragon", "path": path}
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return countTitle(cp, "Rule Match From Another Security Tool")
	}
	for i := range 200 {
		send(core.SeverityMedium, "file-monitoring", fmt.Sprint("/tmp/", i))
	}
	if got := send(core.SeverityMedium, "file-monitoring", "/tmp/last"); got != toolRuleAlerts {
		t.Fatalf("%d alerts for one busy rule", got)
	}
	if got := send(core.SeverityMedium, "other-rule", "/tmp/a"); got != toolRuleAlerts+1 {
		t.Fatalf("another rule is hidden: %d", got)
	}
	for i := range 20 {
		send(core.SeverityHigh, "file-monitoring", fmt.Sprint("/etc/", i))
	}
	if got := send(core.SeverityHigh, "file-monitoring", "/etc/0"); got != toolRuleAlerts+21 {
		t.Fatalf("%d alerts, serious ones must show once each", got)
	}
}

// The many reads of one program must not use up the limit for another one.
func TestABusyProgramDoesNotHideANewOne(t *testing.T) {
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer w.Stop()
	send := func(program, line string) int {
		e := core.NewSecurityEvent("collector:tetragon", "external_finding", core.SeverityMedium, "")
		e.Details = map[string]any{"rule": "file-monitoring", "reported_by": "tetragon", "path": "/etc/shadow", "process_name": program, "command_line": line}
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return countTitle(cp, "Rule Match From Another Security Tool")
	}
	for i := range 50 {
		send("sudo", fmt.Sprint("sudo job ", i))
	}
	busy := send("sudo", "sudo last")
	if busy != toolRuleAlerts+1 { // the first one was new
		t.Fatalf("%d alerts for one busy program", busy)
	}
	if got := send("cat", "cat /etc/shadow"); got != busy+1 {
		t.Fatalf("a new program is hidden: %d", got)
	}
}

// Seen with Tetragon: one program that reads many folders hid the read of a
// password file, and 1-SEC itself was that program.
func TestManyFilesOfOneProgramDoNotHideAnother(t *testing.T) {
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer w.Stop()
	host, _ := os.Hostname()
	send := func(program, path, pid string) int {
		e := core.NewSecurityEvent("collector:tetragon", "external_finding", core.SeverityMedium, "")
		e.Details = map[string]any{"rule": "file-monitoring", "reported_by": "tetragon", "path": path, "process_name": program, "pid": pid, "host_id": host}
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return countTitle(cp, "Rule Match From Another Security Tool")
	}
	for i := range 30 {
		send("1sec", fmt.Sprint("/etc/own", i), strconv.Itoa(os.Getpid()))
		send("backup", fmt.Sprint("/etc/", i), "9")
	}
	if got := send("cat", "/etc/shadow", "10"); got != toolRuleAlerts+1 {
		t.Fatalf("%d alerts", got)
	}
	for i := range 100 {
		send(fmt.Sprint("x", i), "/etc/shadow", "11")
	}
	if got := send("y", "/etc/shadow", "12"); got != 3*toolRuleAlerts {
		t.Fatalf("%d alerts for many programs", got)
	}
}

func TestTheSameMatchShowsAgainLater(t *testing.T) {
	var r repeats
	now := time.Now()
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {time.Second, false}, {toolRepeatPause - time.Second, false}, {toolRepeatPause, true}} {
		if got, _ := r.seen(now.Add(c.after), "a", "kind", "rule", "", 0); got != c.want {
			t.Errorf("after %s: %v", c.after, got)
		}
	}
	for i := range 3 * toolRepeatsKept {
		r.seen(now, fmt.Sprint(i), fmt.Sprint("kind", i), "rule", "", 0)
	}
	if len(r.shown) > toolRepeatsKept {
		t.Fatalf("%d kept", len(r.shown))
	}
}
