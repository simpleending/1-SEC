package main

import (
	"strings"
	"testing"
	"time"
)

// Only render fictional in-memory snapshots. No status or other reads.
func TestDashboardUnavailableWidths(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 8, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		last time.Time
		want string
	}{
		{"first failure", time.Time{}, "No successful status read yet."},
		{"stale", now.Add(-72 * time.Hour), "72h0m0s ago"},
		{"long delay", now.Add(-time.Duration(1<<63 - 1)), "2562047h47m16s ago"},
		{"future", now.Add(time.Second), "STALE   last read age unknown"},
		{"subsecond future", now.Add(time.Millisecond), "STALE   last read age unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := monitorFrame{at: now, last: tc.last, failure: "incomplete or oversized response", issues: []string{"old notice"}, status: monitorStatus{Rust: "running"}}
			for w := 32; w <= 112; w++ {
				for _, opt := range []monitorOptions{{once: true}, {terminal: true, color: true}, {once: true, full: true}} {
					got := alertFrameText(f, w, 9, opt)
					flat := strings.Join(strings.Fields(got), " ")
					for _, want := range []string{"STATUS UNAVAILABLE", f.failure, tc.want, "No current data. Check access and engine status."} {
						if !strings.Contains(flat, strings.Join(strings.Fields(want), " ")) {
							t.Fatalf("width %d missing %q in %q", w, want, got)
						}
					}
					if strings.Contains(got, "old notice") || strings.Contains(got, "Rust") || strings.Contains(got, "...") || strings.Contains(got, "-1s ago") {
						t.Fatal(w, got)
					}
					if opt.terminal && (!strings.Contains(got, "Ctrl+C") || strings.Count(got, "\n") >= 8) {
						t.Fatal(w, got)
					}
				}
			}
		})
	}
}

func TestDashboardNoticeWidths(t *testing.T) {
	for _, issues := range [][]string{
		{"approvals incomplete or oversized response"},
		{"status incomplete", "metrics connection failed", "alerts invalid response", "approvals incomplete or oversized response"},
	} {
		f := monitorFrame{issues: issues}
		for w := 32; w <= 112; w++ {
			for _, opt := range []monitorOptions{{once: true}, {terminal: true}, {terminal: true, color: true}, {once: true, full: true}} {
				got := alertFrameText(f, w, 48, opt)
				_, body, ok := strings.Cut(got, "PARTIAL")
				if !ok || strings.Contains(body, "PARTIAL") {
					t.Fatal(w, got)
				}
				flat := strings.Join(strings.Fields(body), " ")
				for _, issue := range issues {
					var found bool
					_, flat, found = strings.Cut(flat, issue)
					if !found {
						t.Fatalf("width %d lost %q: %q", w, issue, got)
					}
				}
				if !opt.full {
					for _, s := range strings.Split(got, "\n") {
						if len(s) > w {
							t.Fatal(w, s)
						}
					}
				}
			}
		}
	}
}

func TestDashboardNoticeBoundaries(t *testing.T) {
	high := int64(7)
	f := monitorFrame{issues: []string{"status incomplete", "metrics connection failed", "alerts invalid response", "approvals timed out"}}
	f.status.Open.High = &high
	for _, opt := range []monitorOptions{{terminal: true}, {terminal: true, color: true}, {}} {
		got := alertFrameText(f, 32, 9, opt)
		if !strings.Contains(got, "PARTIAL   status incomplete (+3)") {
			t.Fatalf("missing remainder count: %q", got)
		}
		if opt.terminal && (!strings.Contains(got, "Rust unknown") || !strings.Contains(got, "Open high | --once --full") || !strings.Contains(got, "Ctrl+C")) {
			t.Fatal(got)
		}
	}
	for rows := 9; rows <= 36; rows++ {
		got := alertFrameText(f, 32, rows, monitorOptions{terminal: true})
		if (!strings.Contains(got, "PARTIAL   status incomplete (+3)") && !strings.Contains(got, "approvals timed out")) || strings.Count(got, "\n")+1 >= rows {
			t.Fatal(rows, got)
		}
		if !strings.Contains(got, "7 high") && !strings.Contains(got, "Open high | --once --full") {
			t.Fatal("lost open total", rows, got)
		}
	}
}

func TestDashboardShortNoticeReasons(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"incomplete or oversized response", "read/size err"},
		{"connection failed", "conn err"},
		{"invalid response", "bad reply"},
	} {
		f := monitorFrame{issues: []string{"approvals " + tc.reason}}
		got := alertFrameText(f, 32, 9, monitorOptions{terminal: true})
		if !strings.Contains(got, "PARTIAL approvals "+tc.want+"\n") {
			t.Fatalf("%s: %q", tc.reason, got)
		}
		if full := alertFrameText(f, 32, 0, monitorOptions{once: true, full: true}); !strings.Contains(full, "PARTIAL   approvals "+tc.reason) {
			t.Fatal(full)
		}
	}
}

// A later notice must not cost the first section its label, even when
// both reasons are long enough to fill the smallest display.
func TestDashboardCompactNoticePairs(t *testing.T) {
	for _, section := range []string{"metrics", "alerts", "approvals"} {
		for _, reason := range []string{"incomplete", "timed out", "incomplete or oversized response", "invalid response", "connection failed"} {
			issues := []string{section + " " + reason, "extended report timed out"}
			f := monitorFrame{issues: issues}
			for w := 32; w <= 112; w++ {
				got := alertFrameText(f, w, 9, monitorOptions{terminal: true})
				var summary string
				for _, s := range strings.Split(got, "\n") {
					if strings.HasPrefix(s, "PARTIAL") {
						summary = s
					}
				}
				if !strings.Contains(summary, section) || strings.Contains(summary, "...") || len(summary) > w {
					t.Fatalf("%d: lost first notice from %q in %q", w, issues, summary)
				}
				if !strings.Contains(summary, issues[1]) && !strings.HasSuffix(summary, " (+1)") && !strings.HasSuffix(summary, " +1 more") {
					t.Fatalf("%d: missing second notice or count in %q", w, summary)
				}
			}
		}
	}
}

func TestDashboardNoticeControls(t *testing.T) {
	text := strings.Repeat("\u754c", 33)
	f := monitorFrame{issues: []string{"first \x1b[31mnotice\x1b[0m", "next\r\nnotice", text}}
	for w := 32; w <= 112; w++ {
		got := f.render(w+1, 0, monitorOptions{once: true})
		if strings.ContainsAny(got, "\r\x1b") || strings.Count(got, "\u754c") != 33 || !strings.Contains(got, "first notice") || !strings.Contains(strings.Join(strings.Fields(got), " "), "next notice") {
			t.Fatal(w, got)
		}
		for _, row := range strings.Split(got, "\n") {
			if row != monitorFit(row, w) {
				t.Fatalf("unsafe or overwide line %q at %d", row, w)
			}
		}
	}
}
