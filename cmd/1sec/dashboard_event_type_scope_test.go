package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Synthetic snapshots and an injected reader only; no collection, broker, or terminal is opened.
func TestFullDashboardEventTypeRankingScope(t *testing.T) {
	for _, tc := range []struct {
		name, field, want string
		saturated         bool
	}{
		{"saturated", "2500", "2500", true},
		{"measured zero", "0", "0", false},
		{"not reported", "", "unknown", false},
		{"null", "null", "unknown", false},
		{"text", `"2500"`, "unknown", false},
		{"negative", "-1", "unknown", false},
		{"fractional", "1.5", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counts := map[string]int64{"kind0000": 1}
			if tc.saturated {
				for i := 1; i < 1024; i++ {
					counts[fmt.Sprintf("kind%04d", i)] = 1
				}
			}
			total := len(counts)
			if tc.saturated {
				total += 2500
			}
			routing := map[string]any{"events_by_type": counts, "events_routed": total, "routing_skipped": 0}
			if tc.field != "" {
				routing["event_type_overflow"] = json.RawMessage(tc.field)
			}
			payload, err := json.Marshal(map[string]any{"bus": map[string]int{"events_published": total}, "routing": routing})
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			reads := 0
			renderDashboardDetails(&out, monitorStatus{}, func(path string) ([]byte, error) {
				if path != "/api/v1/metrics" {
					return nil, errors.New("no fixture at this path")
				}
				reads++
				return payload, nil
			})
			got := out.String()
			for _, want := range []string{"Top tracked event types (up to 5):", "kind0000:1",
				"Events outside tracked type buckets: " + tc.want + "\n", fmt.Sprintf("events:%d ", total),
				fmt.Sprintf("submitted:%d  skipped:0  dropped:unknown", total)} {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q", want)
				}
			}
			if reads != 1 || strings.Contains(got, "Top Events:") {
				t.Error("expected one metrics snapshot and qualified ranking")
			}
			if tc.saturated && (!strings.Contains(got, "kind0004:1") || strings.Contains(got, "kind0005:1")) {
				t.Error("expected five tracked leaders only")
			}
		})
	}
}
