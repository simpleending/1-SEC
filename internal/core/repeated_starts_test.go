package core

import (
	"testing"
	"time"
)

func TestRepeatedStarts(t *testing.T) {
	now := time.Now()
	start := func(source, host, pid, name, line string, after time.Duration) *SecurityEvent {
		e := NewSecurityEvent("test", "process_start", SeverityInfo, "")
		e.Source, e.Timestamp = source, now.Add(after)
		e.Details["host_id"], e.Details["pid"], e.Details["process_name"], e.Details["command_line"] = host, pid, name, line
		return e
	}
	r := NewRepeatedStarts()
	for _, step := range []struct {
		what string
		e    *SecurityEvent
		want bool
	}{
		{"the first report", start("poll", "PC1", "5", "a.exe", `"C:\a.exe" /x`, 0), false},
		{"another source", start("log", "pc1.example.test", "5", "A.EXE", `C:\a.exe  /x`, time.Second), true},
		{"another source without the line", start("log", "pc1", "5", "a.exe", "", time.Second), true},
		{"the same number for another start", start("log", "pc1", "5", "a.exe", `C:\a.exe /other`, 2*time.Second), false},
		{"the same source again", start("log", "pc1", "5", "a.exe", `C:\a.exe /other`, 3*time.Second), false},
		{"another computer", start("poll", "pc2", "5", "a.exe", `C:\a.exe /other`, 3*time.Second), false},
		{"much later", start("poll", "pc1", "5", "a.exe", `C:\a.exe /other`, time.Hour), false},
		{"no number", start("poll", "pc1", "", "a.exe", "x", 0), false},
	} {
		if got := r.Add(step.e); got != step.want {
			t.Errorf("%s: %v", step.what, got)
		}
	}
	// A report without the line must not hide the better one.
	r = NewRepeatedStarts()
	r.Add(start("poll", "pc1", "9", "b.exe", "", 0))
	if r.Add(start("log", "pc1", "9", "b.exe", "b.exe /secret-thing", 0)) {
		t.Error("the report with the command line is left out")
	}
}
