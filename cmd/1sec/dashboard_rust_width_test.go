package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRustTableLabels(t *testing.T) {
	for _, tc := range []struct {
		wire           string
		flag           any
		label, enabled string
		conflict       bool
	}{
		{"", nil, "unknown", "unknown", false},
		{"private-state", map[string]any{"private": false}, "unknown", "unknown", false},
		{"running", true, "reported running", "true", false},
		{"running", nil, "reported running", "unknown", false},
		{"running", "true", "reported running", "unknown", false},
		{"running", false, "conflicting fields (reported running)", "false", true},
		{"disabled", false, "disabled", "false", false},
		{"disabled", true, "conflicting fields (disabled)", "true", true},
		{"stopped", true, "reported stopped", "true", false},
		{"stopped", false, "reported stopped", "false", false},
		{"enabled_not_running", true, "configured, not running", "true", false},
		{"enabled_not_running", false, "conflicting fields (configured, not running)", "false", true},
		{"running\nprivate", 1.0, "unknown", "unknown", false},
	} {
		if got := rustTableLabels(tc.wire, tc.flag); got != (rustTableState{tc.label, tc.enabled, tc.conflict}) {
			t.Errorf("wire %q: %+v", tc.wire, got)
		}
	}
}

// Exercise rendered frames from invented in-memory replies. No status calls.
func TestDashboardRustWidths(t *testing.T) {
	maxUp := int64(9223372036)
	for _, tc := range []struct{ raw, label string }{
		{"running", "Rust reported running"},
		{"disabled", "Rust disabled"},
		{"enabled_not_running", "Rust not running"},
		{"", "Rust unknown"},
		{"private-unrecognized", "Rust unknown"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			for _, n := range []int{0, 1, 16, 128} {
				rows := make([]map[string]any, n)
				for i := range rows {
					rows[i] = map[string]any{"name": fmt.Sprintf("row_%d", i), "enabled": true}
				}
				s := fixtureInputView(t, "", rows)
				s.Rust = tc.raw
				s.Uptime = &maxUp
				f := monitorFrame{status: s}
				for w := 32; w <= 112; w++ {
					for _, opt := range []monitorOptions{{once: true}, {terminal: true, color: true}} {
						got := f.render(w+1, 24, opt)
						got = strings.NewReplacer("\x1b[H", "", "\x1b[K", "", "\x1b[J", "", "\r", "").Replace(monitorSGR.ReplaceAllString(got, ""))
						var row string
						for _, line := range strings.Split(got, "\n") {
							if strings.Contains(line, "Rust ") {
								row = line
							}
						}
						if tc.raw == "enabled_not_running" {
							row = strings.Replace(row, "Rust configured, not running", "Rust not running", 1)
						}
						if !strings.HasSuffix(row, tc.label) || !strings.Contains(row, fmt.Sprintf("%d/%d", n, n)) || len(row) > w || strings.Contains(row, "...") || strings.Count(got, "Rust ") != 1 || strings.Contains(got, "private") {
							t.Fatalf("width %d, roster %d, want %q in %q", w, n, tc.label, got)
						}
						if w >= 58 && !strings.Contains(row, "up "+(time.Duration(maxUp)*time.Second).String()) {
							t.Fatalf("lost uptime in %q", row)
						}
					}
				}
			}
		})
	}
}

func TestDashboardRustUnknownAndLimits(t *testing.T) {
	for _, v := range []int64{-1, 0, 125, 9223372037} {
		f := monitorFrame{status: monitorStatus{Uptime: &v, Rust: "enabled_not_running"}}
		want := "unknown"
		if v == 0 {
			want = "0s"
		} else if v == 125 {
			want = "2m5s"
		}
		wide := f.render(113, 24, monitorOptions{once: true})
		if !strings.Contains(wide, "     unknown modules enabled   |   up "+want+"   |   Rust configured, not running\n") {
			t.Fatal(wide)
		}
		for w := 32; w <= 112; w++ {
			got := f.render(w+1, 9, monitorOptions{terminal: true})
			if !strings.Contains(got, "not running") || strings.Contains(got, "Rust reported running") || strings.Count(got, "\r\n") >= 9 {
				t.Fatalf("width %d: %q", w, got)
			}
			if w >= 58 && !strings.Contains(got, "up "+want) {
				t.Fatal(w, got)
			}
		}
	}
	stale := monitorFrame{failure: "fixture unavailable", status: monitorStatus{Rust: "running"}}
	if got := stale.render(80, 24, monitorOptions{once: true}); strings.Contains(got, "Rust") {
		t.Fatal("displayed a stale component", got)
	}
}
