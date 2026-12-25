package main

import (
	"fmt"
	"strings"
	"testing"
)

// Exercise the human renderer with static rows only (no engine or history).
func TestPlainSnapshotDisclosesCappedLoadedAlertPage(t *testing.T) {
	fixture := func(n int) monitorFrame {
		f := monitorFrame{alerts: make([]monitorAlert, n)}
		for i := range f.alerts {
			f.alerts[i] = monitorAlert{Severity: "LOW", Status: "OPEN", Module: "demo", Title: fmt.Sprintf("Fixture %02d", i+1)}
		}
		return f
	}
	for _, columns := range []int{33, 80} {
		for _, n := range []int{6, 12} {
			f := fixture(n)
			result := f.render(columns, 30, monitorOptions{once: true})
			note := fmt.Sprintf("Loaded rows: %d\nRows shown: 5. See --once --full\n", n)
			if strings.Count(result, note) != 1 ||
				!strings.Contains(result, "Fixture 05") || strings.Contains(result, "Fixture 06") {
				t.Fatalf("%d columns, %d rows: ambiguous preview: %q", columns, n, result)
			}
			full := f.render(columns, 30, monitorOptions{once: true, full: true})
			if strings.Contains(full, "Rows shown:") || !strings.Contains(full, fmt.Sprintf("Fixture %02d", n)) {
				t.Fatalf("%d columns, %d rows: wrong full-page scope: %q", columns, n, full)
			}
		}
	}
	for _, c := range []struct {
		frame monitorFrame
		opt   monitorOptions
	}{
		{monitorFrame{}, monitorOptions{once: true}}, // unavailable
		{fixture(0), monitorOptions{once: true}},     // present but empty
		{fixture(5), monitorOptions{once: true}},     // exactly the preview limit
		{fixture(6), monitorOptions{once: false}},    // polling, not a saved snapshot
		{fixture(6), monitorOptions{once: true, terminal: true}},
	} {
		if s := c.frame.render(80, 30, c.opt); strings.Contains(s, "Rows shown:") {
			t.Fatalf("unexpected capped snapshot note: %q", s)
		}
	}
}
