package main

import (
	"strings"
	"testing"
)

// A plain snapshot must explain the order of its text columns without color.
func TestPlainSnapshotAlertColumnHeadings(t *testing.T) {
	frame := monitorFrame{alerts: []monitorAlert{
		{Severity: "HIGH", Status: "OPEN", Module: "inventory", Title: "Scheduled maintenance"},
		{Severity: "LOW", Status: "RESOLVED", Module: "inventory", Title: "Completed update"},
	}}
	output := frame.render(80, 24, monitorOptions{once: true})
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	var index int
	count := 0
	for i, text := range lines {
		if strings.Join(strings.Fields(text), " ") == "Severity State Module Title" {
			count++
			index = i
		}
		// Inputs and header are ASCII, so byte length equals visible columns.
		if len(text) >= 80 || strings.ContainsAny(text, "\x1b\r\t") {
			t.Fatalf("invalid plain row: %q", text)
		}
	}
	if len(lines) > 24 || count != 1 || index+2 >= len(lines) {
		t.Fatalf("wanted a single header before two rows in a 24-line frame, got %d lines and %d headers", len(lines), count)
	}
	for i, want := range []string{
		"HIGH OPEN inventory Scheduled maintenance", "LOW RESOLVED inventory Completed update",
	} {
		if got := strings.Join(strings.Fields(lines[index+1+i]), " "); got != want {
			t.Errorf("plain row %d: got %q, want %q", i+1, got, want)
		}
	}
	// Align headings and regular short values at the same four columns.
	header, row := lines[index], lines[index+1]
	for i, label := range []string{"Severity", "State", "Module", "Title"} {
		value := []string{"HIGH", "OPEN", "inventory", "Scheduled"}[i]
		if strings.Index(header, label) != strings.Index(row, value) {
			t.Errorf("heading %q does not align with %q", label, value)
		}
	}

	// Compact snapshots use individually labeled fields rather than a table. A live panel has
	// its own height budget; an unavailable/empty page has no table.
	cases := []struct {
		name  string
		frame monitorFrame
		width int
		opt   monitorOptions
	}{
		{"compact", frame, 40, monitorOptions{once: true}},
		{"live", frame, 80, monitorOptions{terminal: true}},
		{"unavailable", monitorFrame{}, 80, monitorOptions{once: true}},
		{"empty", monitorFrame{alerts: []monitorAlert{}}, 80, monitorOptions{once: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(strings.Join(strings.Fields(tc.frame.render(tc.width, 24, tc.opt)), " "), "Severity State Module Title") {
				t.Error("unexpected wide snapshot table heading")
			}
		})
	}
}

// The same renderer invoked by the snapshot CLI selects the labeled fallback.
// No polling, OS integration, or external data is used by this fixture.
func TestPlainAlertAccessibleFieldsInFrame(t *testing.T) {
	frame := monitorFrame{alerts: []monitorAlert{
		{Severity: "UNFAMILIAR_LEVEL", Status: "UNFAMILIAR_DISPLAY_STATE", Module: "fictional-module-reader", Title: "Quiet room"},
	}}
	for _, width := range []int{40, 80} {
		output := frame.render(width, 24, monitorOptions{once: true})
		for _, want := range []string{"Severity: UNFAMILIAR_LEVEL", "State: UNFAMILIAR_DISPLAY_STATE", "Module: fictional-module-reader", "Title: Quiet room"} {
			if !strings.Contains(output, want) {
				t.Fatalf("width %d lacks %q: %s", width, want, output)
			}
		}
		for _, row := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
			if len(row) >= width || strings.ContainsAny(row, "\r\x1b\t") {
				t.Fatalf("invalid ASCII snapshot row %q", row)
			}
		}
		if strings.Contains(output, "Severity State Module Title") {
			t.Fatal("unexpected wide-table headers")
		}
		if width == 80 && strings.Count(output, "\n") > 24 {
			t.Fatal("80x24 sample should still fit")
		}
	}
}
