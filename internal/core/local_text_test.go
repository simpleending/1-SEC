package core

import (
	"strings"
	"testing"
)

func TestCommandLinesStayOffTheBus(t *testing.T) {
	event := NewSecurityEvent("collector", "process_start", SeverityInfo, "started")
	event.Details["command_line"] = `tool.exe --password hunter2 iex(DownloadString)`
	event.Details["process_name"] = "tool.exe"
	HoldCommandLines(event)
	data, err := event.Marshal()
	if err != nil || strings.Contains(string(data), "hunter2") {
		t.Fatalf("the secret is in the stored event: %s %v", data, err)
	}
	full := FullCommandLines(event)
	if full.Details["command_line"] != `tool.exe --password hunter2 iex(DownloadString)` || full.Details["process_name"] != "tool.exe" {
		t.Fatalf("the check does not see the whole line: %v", full.Details)
	}
	if strings.Contains(event.Details["command_line"].(string), "hunter2") {
		t.Fatal("the shared event was changed back")
	}
	plain := NewSecurityEvent("collector", "process_start", SeverityInfo, "started")
	plain.Details["command_line"] = "notepad.exe"
	HoldCommandLines(plain)
	if FullCommandLines(plain) != plain {
		t.Error("a line without secrets needs no copy")
	}
}

func TestHeldCommandLinesAreBounded(t *testing.T) {
	long := " --token " + strings.Repeat("x", 1<<20)
	var first *SecurityEvent
	for i := range 40 {
		event := NewSecurityEvent("collector", "process_start", SeverityInfo, "started")
		event.Details["command_line"] = long
		HoldCommandLines(event)
		if i == 0 {
			first = event
		}
	}
	if localText.bytes > localTextBytes || len(localText.held) != len(localText.order) {
		t.Fatalf("%d bytes, %d events, %d in order", localText.bytes, len(localText.held), len(localText.order))
	}
	if FullCommandLines(first) != first {
		t.Error("the oldest line was not dropped")
	}
}
