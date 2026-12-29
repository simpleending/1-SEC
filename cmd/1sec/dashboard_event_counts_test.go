package main

import (
	"strings"
	"testing"
)

// Check the layout independently of the producer or any status request.
func TestDashboardEventCountWidths(t *testing.T) {
	var missing *int64
	zero, one, medium, large := int64(0), int64(1), int64(1234567), int64(9223372036854775807)
	for _, tc := range []struct {
		name, rate     string
		n              *int64
		count, dropped string
	}{
		{"missing", "unknown", missing, "unknown", "unknown"},
		{"zero", "reset", &zero, "0", "unknown"},
		{"positive", "sampling", &one, "1", "1"},
		{"medium", "235.0/s", &medium, "1234567", "1234567"},
		{"large", "9223372036854775807000000000.0/s", &large, "9223372036854775807", "9223372036854775807"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := monitorFrame{rate: tc.rate}
			f.metrics.Bus = map[string]*int64{"events_published": tc.n, "events_failed": tc.n, "delivery_errors": tc.n, "messages_terminated": tc.n}
			f.metrics.Routing.Skipped = tc.n
			f.metrics.Routing.Dropped = tc.n
			for w := 32; w <= 112; w++ {
				for _, o := range []monitorOptions{{once: true}, {terminal: true}, {terminal: true, color: true}, {once: true, full: true}} {
					got := alertFrameText(f, w, 32, o)
					flat := " " + strings.ToLower(strings.Join(strings.Fields(got), " ")) + " "
					for _, phrase := range []string{"published " + tc.count, tc.rate, "publish failures " + tc.count, "unmatched " + tc.count, "drops " + tc.dropped, "receipt errors " + tc.count, "terminated " + tc.count, "dashboard --exposure"} {
						if !strings.Contains(flat, " "+phrase+" ") {
							t.Fatalf("width %d missing %q in %q", w, phrase, got)
						}
					}
					for _, s := range strings.Split(got, "\n") {
						if !o.full && len(s) > w {
							t.Fatalf("width %d overflowed: %q", w, s)
						}
					}
				}
			}
		})
	}
}

func TestDashboardDistinctEventCounts(t *testing.T) {
	n := []int64{12, 34, 56, 78, 91, 23}
	f := monitorFrame{rate: "45.0/s"}
	f.metrics.Bus = map[string]*int64{"events_published": &n[0], "events_failed": &n[1], "delivery_errors": &n[4], "messages_terminated": &n[5]}
	f.metrics.Routing.Skipped = &n[2]
	f.metrics.Routing.Dropped = &n[3]
	for w := 32; w <= 112; w++ {
		got := alertFrameText(f, w, 32, monitorOptions{once: true})
		for _, s := range []string{"published 12", "publish failures 34", "unmatched 56", "drops 78", "receipt errors 91", "terminated 23"} {
			if strings.Count(strings.ToLower(got), s) != 1 {
				t.Fatal(w, s, got)
			}
		}
	}
}
