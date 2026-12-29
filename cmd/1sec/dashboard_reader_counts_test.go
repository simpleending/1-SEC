package main

import (
	"strings"
	"testing"
)

// These fixtures supply only display values. No file reader or client is started.
const readerFixture = `{"active":7,"waiting_for_line":3,"impaired":2,"starts":12,"interruptions":4,"reopens":1,"lines":500,"unconfirmed_lines":93,"unfinished_at_boundary":0,"last_line_receipt":"2026-12-19T12:00:00Z"}`
const readerFixtureMax = `{"active":18446744073709551615,"waiting_for_line":18446744073709551615,"impaired":18446744073709551615,"starts":18446744073709551615,"interruptions":18446744073709551615,"reopens":0,"lines":18446744073709551615,"unconfirmed_lines":18446744073709551615,"unfinished_at_boundary":0,"last_line_receipt":"2026-12-19T12:00:00Z"}`

func TestReaderCountWidths(t *testing.T) {
	const maxValue = "18446744073709551615"
	for _, tc := range []struct{ raw, want string }{
		{readerFixture, "File readers impaired 2 waiting 3 active 7 unconfirmed 93"},
		{readerFixtureMax, "File readers impaired " + maxValue + " waiting " + maxValue + " active " + maxValue + " unconfirmed " + maxValue},
		{`{"active":0,"waiting_for_line":0,"impaired":0,"starts":0,"interruptions":0,"reopens":0,"lines":0,"unconfirmed_lines":0,"unfinished_at_boundary":0}`, "File readers impaired 0 waiting 0 active 0 unconfirmed 0"},
		{`{"active":1}`, "File readers unknown"},
		{`{"active":1,"waiting_for_line":2,"impaired":0,"starts":1,"interruptions":0,"reopens":0,"lines":0,"unconfirmed_lines":0,"unfinished_at_boundary":0}`, "File readers unknown"},
		{"null", ""}, {"", ""},
	} {
		var f monitorFrame
		f.status.FileReaders = []byte(tc.raw)
		for w := 32; w <= 112; w++ {
			for _, o := range []monitorOptions{{once: true}, {once: true, full: true}, {terminal: true}, {terminal: true, color: true}} {
				got := alertFrameText(f, w, 50, o)
				flat := strings.Join(strings.Fields(got), " ")
				if strings.Contains(got, "File readers") != (tc.want != "") || !strings.Contains(flat, tc.want) {
					t.Fatalf("width %d expected %q in %q", w, tc.want, got)
				}
				if o.full && !strings.Contains(got, fileReaderStatus(f.status.FileReaders, nil)) {
					t.Fatal("changed full snapshot")
				}
				for _, line := range strings.Split(got, "\n") {
					if !o.full && len(line) > w {
						t.Fatal(w, line)
					}
					if strings.HasPrefix(line, "File readers") && strings.HasSuffix(line, "...") {
						t.Fatal(w, line)
					}
				}
			}
		}
	}
}

func TestReaderCountShortFrames(t *testing.T) {
	maxCount := int64(9223372036854775807)
	f := monitorFrame{issues: []string{"status incomplete", "metrics connection failed", "approvals timed out"}}
	f.status.FileReaders = []byte(readerFixtureMax)
	f.status.Open.High, f.status.Open.Critical = &maxCount, &maxCount
	const value = "18446744073709551615"
	for _, w := range []int{32, 33, 41, 57, 58, 64, 80, 92, 112} {
		for h := 9; h <= 44; h++ {
			for _, colored := range []bool{false, true} {
				got := alertFrameText(f, w, h, monitorOptions{terminal: true, color: colored})
				flat := strings.Join(strings.Fields(got), " ")
				if strings.Count(got, "\n")+1 >= h || !strings.Contains(got, "Ctrl+C") || !strings.Contains(got, "PARTIAL") {
					t.Fatal(w, h, got)
				}
				for _, row := range strings.Split(got, "\n") {
					if len(row) > w {
						t.Fatal(w, h, row)
					}
				}
				totals := strings.Contains(got, "9223372036854775807 high") && strings.Contains(got, "9223372036854775807 critical")
				if !totals && !strings.Contains(got, "Open critical+high --once --full") {
					t.Fatal(w, h, got)
				}
				n := strings.Count(got, value)
				// A short screen can fit both priority values on one line without expanding all four.
				paired := n == 2 && strings.Contains(got, "Readers impaired "+value+" unconfirmed "+value)
				if n != 0 && n != 4 && !paired {
					t.Fatal("partial expansion", w, h, got)
				}
				if h == 44 && (n != 4 || !strings.Contains(flat, "approvals timed out") || !strings.Contains(flat, "File readers impaired "+value)) {
					t.Fatal("lost a notice or count", w, h, got)
				}
			}
		}
	}
}

func TestReaderCompactCounts(t *testing.T) {
	const maxCount = ^uint64(0)
	for _, tc := range []struct {
		impaired, waiting, active, unconfirmed uint64
		want                                   string
	}{
		{1, 2, 3, 4, "Readers impaired 1 unconfirmed 4"},
		{1, 2, 3, 0, "Readers impaired 1 + more"},
		{0, 2, 3, 4, "Readers unconfirmed 4 + more"},
		{0, 2, 3, 0, "Readers waiting 2 + more"},
		{0, 0, 3, 0, "Readers active 3 + more"},
		{maxCount, 0, maxCount, maxCount, "Readers: impaired + unconfirmed"},
		{0, 0, 0, maxCount, "Readers: unconfirmed + more"},
	} {
		got, expanded := layoutReaderCounts(32, tc.impaired, tc.waiting, tc.active, tc.unconfirmed)
		if got != tc.want || len(expanded) < 2 {
			t.Fatal(tc, got, expanded)
		}
		for _, s := range expanded {
			if len(s) > 32 {
				t.Fatal(s)
			}
		}
	}
	for _, w := range []int{0, 65, 112} {
		want := "File readers   impaired 2   waiting 3   active 7   unconfirmed 93"
		got, expanded := layoutReaderCounts(w, 2, 3, 7, 93)
		if got != want || len(expanded) != 0 {
			t.Fatal(w, got, expanded)
		}
	}
}
