package iot

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func stopOf(from string, host int) *core.SecurityEvent {
	return event("protocol_message", from, fmt.Sprintf("10.20.0.%d", host), "protocol", "s7comm", "function_code", 0x29, "function_name", "PLC Stop", "dest_port", 102, "reported_by", "zeek")
}

// says gives the alerts of one type as severity and description.
func says(cp *capturingPipeline, kind string) (out []string) {
	for _, a := range cp.ofType(kind) {
		out = append(out, a.Severity.String()+" "+a.Title+": "+a.Description)
	}
	return out
}

func TestEveryStoppedControllerIsNamed(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), map[string]any{})
	for i := range 40 {
		send(t, s, stopOf("10.20.9.5", 20+i), stopOf("10.20.9.5", 20+i))
	}
	got := says(cp, "s7_control_command")
	if len(got) != 1 || !strings.Contains(got[0], "10.20.0.20") {
		t.Fatalf("the first stop must be reported at once and alone: %q", got)
	}
	s.tellSums()
	got = says(cp, "s7_control_command")
	if len(got) != 2 || !strings.HasPrefix(got[1], "CRITICAL ") || !strings.Contains(got[1], "39 more controllers") {
		t.Fatalf("%q", got)
	}
	for i := range 39 {
		if !strings.Contains(got[1]+",", fmt.Sprintf(" 10.20.0.%d,", 21+i)) && !strings.Contains(got[1], fmt.Sprintf(" 10.20.0.%d.", 21+i)) {
			t.Errorf("10.20.0.%d is not named", 21+i)
		}
	}
	s.tellSums()
	if cp.count() != 2 {
		t.Fatal("a sum is told once")
	}
}

// A planned stop must not hide the next controller, however it comes.
func TestAPlannedStopHidesNothing(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), map[string]any{})
	s.plant.sumAfter = 20 * time.Millisecond // nothing runs yet
	send(t, s, stopOf("10.20.9.5", 20), stopOf("10.20.9.5", 21))
	for end := time.Now().Add(20 * time.Second); len(cp.ofType("s7_control_command")) < 2; time.Sleep(5 * time.Millisecond) { // by its own clock
		if time.Now().After(end) {
			t.Fatal("the sum did not come")
		}
	}
	if got := says(cp, "s7_control_command"); !strings.Contains(got[1], "for 10.20.0.21") || strings.Contains(got[1], "(Sum)") {
		t.Fatalf("one more controller has its own ordinary alert: %q", got)
	}
	s.plant.mu.Lock()
	s.plant.sumAfter = time.Hour
	s.plant.mu.Unlock()
	send(t, s, stopOf("10.20.9.5", 22))
	if got := says(cp, "s7_control_command"); len(got) != 3 || !strings.Contains(got[2], "10.20.0.22") {
		t.Fatalf("after the sum the next one is told at once: %q", got)
	}
	// Another sender, and another order of the same sender, do not wait.
	send(t, s, stopOf("10.20.9.6", 23), event("protocol_message", "10.20.9.5", "10.20.0.24", "protocol", "dnp3", "function_code", 13))
	if len(cp.ofType("s7_control_command")) != 4 || len(cp.ofType("dnp3_control_command")) != 1 {
		t.Fatalf("%q", cp.alertTitles())
	}
	// Nothing that is collected is lost when the engine stops.
	send(t, s, stopOf("10.20.9.5", 25))
	before := cp.count()
	_ = s.Stop()
	if got := says(cp, "s7_control_command"); cp.count() != before+1 || !slices.ContainsFunc(got, func(a string) bool { return strings.Contains(a, "10.20.0.25") }) {
		t.Fatalf("%q", got)
	}
}

func TestSumsAreBounded(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), map[string]any{})
	e := event("protocol_message", "10.20.9.5", "10.20.0.1")
	raise := func(severity core.Severity, key, place string) {
		s.raiseEach(e, severity, "Title", "Text.", "s7_control_command", key, place, "controllers")
	}
	for i := range mostSummed + 500 {
		raise(core.SeverityHigh, "a", fmt.Sprint("plc\x1b-", i))
	}
	raise(core.SeverityCritical, "a", "worse")
	if got := says(cp, "s7_control_command"); len(got) != 2 || !strings.HasPrefix(got[1], "CRITICAL") {
		t.Fatalf("something worse must not wait: %q", got)
	}
	s.tellSums()
	got := says(cp, "s7_control_command")
	if len(got) != 3 || !strings.Contains(got[2], "1000 or more controllers") || !strings.Contains(got[2], "950 not named") || strings.Contains(got[2], "\x1b") || len(got[2]) > 4000 {
		t.Fatalf("%d %q", len(got), got[len(got)-1])
	}
	// One at a time over an hour: the first few at once, then together.
	before := cp.count()
	for i := range 100 {
		raise(core.SeverityHigh, "b", fmt.Sprint(i))
		if i < soonAlerts {
			s.tellSums()
		}
	}
	if n := cp.count() - before; n != soonAlerts+1 {
		t.Fatalf("%d alerts", n)
	}
	// A planned LOW order with its long wait must not slow down the serious ones.
	s.tellSums()
	raise(core.SeverityLow, "d", "1")
	raise(core.SeverityHigh, "d", "2")
	if s.plant.openSums != 2 {
		t.Fatalf("%d sums are open, the serious one needs its own", s.plant.openSums)
	}
	for i := range mostSums + 10 {
		raise(core.SeverityLow, fmt.Sprint("c", i), "x")
	}
	if s.plant.openSums > mostSums {
		t.Fatal(s.plant.openSums)
	}
}

// A stranger that changes forty learned controllers is one cause too.
func TestNewContactsAreSummed(t *testing.T) {
	s, cp := startIn(t, t.TempDir(), plantSettings)
	now := time.Now()
	s.at(now)
	for i := range 40 {
		send(t, s, modbus("10.20.0.2", fmt.Sprintf("10.20.0.%d", 20+i), 16))
	}
	s.at(now.Add(8 * 24 * time.Hour))
	for i := range 40 {
		send(t, s, modbus("10.20.0.66", fmt.Sprintf("10.20.0.%d", 20+i), 16), modbus("203.0.113.9", fmt.Sprintf("10.20.0.%d", 20+i), 16))
	}
	s.tellSums()
	for kind, severity := range map[string]string{"ot_new_contact": "HIGH", "ot_command_outside": "CRITICAL"} {
		got := says(cp, kind)
		if len(got) != 2 || !strings.HasPrefix(got[1], severity) || !strings.Contains(got[1], "39 more c") || !strings.Contains(got[1], "10.20.0.59") {
			t.Errorf("%s: %q", kind, got)
		}
	}
}
