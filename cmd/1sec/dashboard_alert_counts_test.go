package main

import (
	"strings"
	"testing"
)

// Exercise only display of invented, already supplied counts.
func alertFrameText(f monitorFrame, w, rows int, opt monitorOptions) string {
	raw := monitorSGR.ReplaceAllString(f.render(w+1, rows, opt), "")
	return strings.NewReplacer("\x1b[H", "", "\x1b[K", "", "\x1b[J", "", "\r", "").Replace(raw)
}

func TestDashboardOpenCounts(t *testing.T) {
	zero, high, critical, bad, large := int64(0), int64(7), int64(1), int64(-7), int64(9223372036854775807)
	for _, tc := range []struct {
		name string
		c, h *int64
		want string
	}{
		{"only high", nil, &high, "unknown critical, 7 high"},
		{"only critical", &critical, nil, "1 critical, unknown high"},
		{"partial zero", nil, &zero, "unknown critical, 0 high"},
		{"invalid cancels positive", &bad, &high, "unknown critical, 7 high"},
		{"invalid high", &large, &bad, "9223372036854775807 critical, unknown high"},
		{"both invalid", &bad, &bad, "unknown critical, unknown high"},
		{"overflow", &large, &large, "9223372036854775807 critical, 9223372036854775807 high"},
		{"complete", &critical, &high, "1 critical, 7 high"},
		{"older reply", nil, nil, ""},
		{"quiet", &zero, &zero, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f monitorFrame
			f.status.Open.Critical, f.status.Open.High = tc.c, tc.h
			for w := 32; w <= 112; w++ {
				for _, o := range []monitorOptions{{once: true}, {terminal: true, color: true}, {once: true, full: true}} {
					got := alertFrameText(f, w, 32, o)
					// The two-line fallback uses a line break instead of a comma.
					flat := strings.Join(strings.Fields(strings.Replace(got, "critical\n", "critical, ", 1)), " ")
					flat = strings.Replace(flat, "All open ", "Open in all alerts ", 1)
					if tc.want == "" {
						if strings.Contains(flat, "Open in all alerts") {
							t.Fatalf("unexpected totals at %d: %s", w, got)
						}
					} else if !strings.Contains(flat, "Open in all alerts "+tc.want+" ") {
						t.Fatalf("width %d missing %q in %q", w, tc.want, got)
					}
				}
			}
		})
	}
}

func TestDashboardPageCounts(t *testing.T) {
	retained := int64(9223372036854775807)
	high := monitorAlert{Severity: "HIGH", Status: "OPEN"}
	for _, tc := range []struct {
		name        string
		page        []monitorAlert
		wide, small string
	}{
		{"absent", nil, "page unavailable", "page unavailable"},
		{"empty", []monitorAlert{}, "0 high/critical in latest 0 (open)", "Page empty (0 alerts)"},
		{"known", []monitorAlert{high, high}, "2 high/critical in latest 2 (open)", "2/2 open high/critical on page"},
		{"mixed", []monitorAlert{high, {}, {}}, "2 unclassified; 1 known open high/critical in latest 3", "2 unclassified; latest 3\n1 known open high/critical"},
		{"unknown", make([]monitorAlert, 100), "100 unclassified; 0 known open high/critical in latest 100", "100 unclassified; latest 100\n0 known open high/critical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := monitorFrame{status: monitorStatus{Retained: &retained}, alerts: tc.page, gap: true}
			for w := 32; w <= 112; w++ {
				for _, o := range []monitorOptions{{once: true}, {terminal: true, color: true}, {once: true, full: true}} {
					got := alertFrameText(f, w, 32, o)
					if (!strings.Contains(got, tc.wide) && (o.full || !strings.Contains(got, tc.small))) ||
						(!strings.Contains(got, "9223372036854775807 retained") && !strings.Contains(got, "Retained 9223372036854775807")) ||
						!strings.Contains(strings.ToLower(got), "new count unknown") {
						t.Fatalf("width %d lost page context: %q", w, got)
					}
				}
			}
		})
	}
}

func TestDashboardShortOpenCounts(t *testing.T) {
	n := int64(9223372036854775807)
	var f monitorFrame
	f.status.Open.High, f.status.Open.Critical = &n, &n
	for _, w := range []int{32, 42, 58, 80, 112} {
		for rows := 9; rows <= 30; rows++ {
			got := alertFrameText(f, w, rows, monitorOptions{terminal: true, color: true})
			hasTotals := strings.Contains(got, "9223372036854775807 high") && strings.Contains(got, "9223372036854775807 critical")
			if !hasTotals && (!strings.Contains(got, "Open critical+high --once --full") || strings.Contains(got, "Open in all alerts")) {
				t.Fatalf("%dx%d hid or split the open counts: %q", w, rows, got)
			}
			if strings.Count(got, "\n")+1 >= rows || !strings.Contains(got, "Ctrl+C") {
				t.Fatal(w, rows, got)
			}
		}
	}
	for _, tc := range []struct {
		c, h *int64
		hint string
	}{
		{nil, &n, "Open high | --once --full"},
		{&n, nil, "Open critical | --once --full"},
		{nil, nil, "More data in --once --full"},
	} {
		f.status.Open.Critical, f.status.Open.High = tc.c, tc.h
		if got := alertFrameText(f, 32, 9, monitorOptions{terminal: true}); !strings.Contains(got, tc.hint) {
			t.Fatalf("expected %q in %q", tc.hint, got)
		}
	}
	f.status.Open.Critical, f.status.Open.High = &n, &n
	f.failure = "unavailable"
	if got := alertFrameText(f, 32, 9, monitorOptions{terminal: true}); strings.Contains(got, "critical") {
		t.Fatal("showed stale counts", got)
	}
}
