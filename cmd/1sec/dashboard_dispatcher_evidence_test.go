package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Exercise the existing dashboard read, not the dispatcher's control paths.
func TestFullDashboardWebhookEvidenceReadback(t *testing.T) {
	const empty = `{"queue_depth":0,"queue_capacity":32,"dead_letters":0,"open_circuits":0,"workers":2,"max_retries":3}`
	const partial = `{"queue_depth":1,"dead_letters":4,"open_circuits":"bad","workers":null,"max_retries":2,"private_url":"unprinted-private-sentinel"}`
	const odds = `{"queue_depth":8,"queue_capacity":4,"dead_letters":9007199254740992,"open_circuits":-1,"workers":2,"max_retries":1.5}`
	for _, tc := range []struct {
		name, body string
		denied     bool
		want       []string
		forbid     []string
	}{
		{"explicit-zero", empty, false, []string{"Queue depth: 0; capacity: 32", "Retained dead letters: 0; open circuits: 0", "Configured workers: 2; retry limit: 3"}, nil},
		{"partial", partial, false, []string{"Queue depth: 1; capacity: unknown", "Retained dead letters: 4; open circuits: unknown", "Configured workers: unknown; retry limit: 2"}, []string{"unprinted-private-sentinel"}},
		{"conflicting-and-malformed", odds, false, []string{"Queue depth: unknown; capacity: unknown", "Retained dead letters: unknown; open circuits: unknown", "Configured workers: 2; retry limit: unknown"}, nil},
		{"explicit-unconfigured", `{"message":"webhook dispatcher not configured"}`, false, []string{"not configured (reported by engine)"}, []string{"Queue depth: 0"}},
		{"contradictory-unconfigured", `{"message":"webhook dispatcher not configured","queue_depth":0}`, false, []string{"Dispatcher statistics: unknown"}, []string{"not configured (reported by engine)", "Queue depth: 0"}},
		{"missing", `{}`, false, []string{"Dispatcher statistics: unknown"}, []string{"not configured (reported by engine)", "Queue depth: 0"}},
		{"all-null", `{"queue_depth":null,"dead_letters":null}`, false, []string{"Dispatcher statistics: unknown"}, []string{"Queue depth: 0"}},
		{"invalid", "[", false, []string{"Dispatcher statistics: unknown"}, []string{"not configured (reported by engine)", "Queue depth: 0"}},
		{"denied", empty, true, []string{"Dispatcher statistics: unavailable"}, []string{"Queue depth: 0", "unprinted-private-sentinel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			fetch := func(path string) ([]byte, error) {
				if strings.Contains(path, "webhook") {
					if path != "/api/v1/enforce/webhooks/stats" {
						t.Fatalf("unexpected webhook read %s", path)
					}
					count++
					if tc.denied {
						return []byte(tc.body), errors.New("unprinted-private-sentinel")
					}
					return []byte(tc.body), nil
				}
				return nil, errors.New("not provided")
			}
			var out bytes.Buffer
			renderDashboardDetails(&out, monitorStatus{}, fetch)
			got := out.String()
			if count != 1 || strings.Count(got, "Independent receiver delivery: unknown") != 1 {
				t.Fatal(count, got)
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Fatalf("missing %q: %s", want, got)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Fatalf("unexpected %q: %s", bad, got)
				}
			}
		})
	}
}
