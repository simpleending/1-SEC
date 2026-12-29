package main

import (
	"strings"
	"testing"
)

func TestPlainPartialNoticeListKeepsLaterNoticesVisible(t *testing.T) {
	first := "First fixture notice: " + strings.Repeat("a", 28)
	second := "Second fixture notice: " + strings.Repeat("b", 25)
	last := "Last fixture notice"
	frame := monitorFrame{issues: []string{first, second, last}}
	for _, width := range []int{33, 80, 93} {
		out := frame.render(width, 96, monitorOptions{once: true})
		start := strings.Index(out, "PARTIAL\n")
		if start < 0 {
			t.Fatalf("%d columns: missing notice list: %q", width, out)
		}
		lines := strings.Split(out[start:], "\n")
		// Check every word in order, including text on continuation lines.
		flat := strings.Join(strings.Fields(out[start:]), " ")
		want := "PARTIAL - " + first + " - " + second + " - " + last + " "
		if strings.Count(out[start:], "\n  - ") != 3 || !strings.HasPrefix(flat, want) {
			t.Fatalf("%d columns: lost or reordered notice: %q", width, out)
		}
		for _, line := range lines[1:] {
			if len(line) >= width || strings.ContainsAny(line, "\r\x1b") {
				t.Fatalf("%d columns: unsafe or oversized text %q", width, line)
			}
		}
	}
	// Only the plain preview uses a bulleted list.
	for _, opt := range []monitorOptions{{once: true, full: true}, {terminal: true}, {}} {
		out := frame.render(80, 96, opt)
		if !strings.Contains(out, "PARTIAL   First") || strings.Contains(out, "  - "+last) {
			t.Fatalf("changed non-preview format: %q", out)
		}
	}
}

func TestPlainPartialNoticeListPreservesFittingOrSingleNotices(t *testing.T) {
	for _, tc := range []struct {
		values []string
		text   string
	}{
		{[]string{"One", "Two"}, "PARTIAL   One  /  Two"},
		{[]string{"One"}, "PARTIAL   One"},
		{[]string{"One " + strings.Repeat("x", 50)}, "PARTIAL   One\n    " + strings.Repeat("x", 28) + "\n    " + strings.Repeat("x", 22)},
	} {
		frame := monitorFrame{issues: tc.values}
		out := frame.render(33, 96, monitorOptions{once: true})
		if !strings.Contains(out, tc.text) || strings.Contains(out, "PARTIAL\n") {
			t.Fatalf("changed short or single notice: %q", out)
		}
	}
	if strings.Contains((monitorFrame{}).render(80, 96, monitorOptions{once: true}), "PARTIAL") {
		t.Fatal("unexpected partial notice in a frame without issues")
	}
}
