package main

import (
	"strings"
	"testing"
)

func TestPlainAlertTableFitBoundaries(t *testing.T) {
	base := [4]string{"HIGH", "OPEN", "inventory", "Scheduled maintenance"}
	if !plainAlertFitsTable(base, 79) || plainAlertFitsTable(base, 61) {
		t.Fatal("incorrect table choice")
	}
	for _, tc := range []struct {
		column int
		value  string
	}{
		{0, "FUTURE_LEVEL"}, {1, "FUTURE_DISPLAY_STATE"}, {2, "module-with-a-long-name"},
		{3, strings.Repeat("x", 34)}, {1, ""}, {2, "café"}, {3, "row\nnext"}, {0, "\x1b[31mHIGH\x1b[0m"},
	} {
		fields := base
		fields[tc.column] = tc.value
		if plainAlertFitsTable(fields, 79) {
			t.Errorf("table could lose or shift %q", tc.value)
		}
	}
}

func TestPlainAlertLabelWrapPreservesSafeValues(t *testing.T) {
	cases := [][4]string{
		{"FUTURE_LEVEL", "LONG_STATE_NOT_PREVIOUSLY_KNOWN", "fictional-module-" + strings.Repeat("x", 70), "A title with internal  spacing"},
		{"\x1b[31mHIGH\x1b[0m", "REVIEW\nONLY", "", "résumé " + strings.Repeat("界", 39)},
		{"LOW", "OPEN", "names", "A title with a long token " + strings.Repeat("z", 98)},
	}
	for _, width := range []int{32, 39, 61, 62, 79} {
		for _, fields := range cases {
			var lines []string
			appendPlainAlertFields(fields, width, func(s string) { lines = append(lines, s) })
			labels := [4]string{"Severity: ", "State: ", "Module: ", "Title: "}
			var got [4]string
			n := -1
			for _, line := range lines {
				used := 0
				for _, r := range line {
					if r < ' ' || r == 127 {
						t.Fatalf("control in %q", line)
					}
					used++
					if r > 126 {
						used++
					}
				}
				if used > width {
					t.Fatalf("width %d: %q", width, line)
				}
				if strings.HasPrefix(line, "  ") && n >= 0 {
					got[n] += line[2:]
					continue
				}
				n++
				if n >= len(labels) || !strings.HasPrefix(line, labels[n]) {
					t.Fatalf("unlabelled field %q", line)
				}
				got[n] = strings.TrimPrefix(line, labels[n])
			}
			if n != 3 {
				t.Fatalf("got %d fields", n+1)
			}
			for i, s := range fields {
				want := s
				if want == "\x1b[31mHIGH\x1b[0m" {
					want = "HIGH"
				}
				if want == "REVIEW\nONLY" {
					want = "REVIEW ONLY"
				}
				if want == "" {
					want = "(empty)"
				}
				if got[i] != want {
					t.Fatalf("field %d got %q, want %q", i, got[i], want)
				}
			}
		}
	}
}
