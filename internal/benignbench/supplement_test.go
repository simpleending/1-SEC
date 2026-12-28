package benignbench

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// These routes have no selected-input counters. Keep their denominators
// separate and check the executed branches in a dedicated coverage run.
func TestBenignSupplement(t *testing.T) {
	for _, tc := range []struct {
		index int
		kind  string
	}{{5, "file_modified"}, {7, "email_received"}} {
		t.Run(tc.kind, func(t *testing.T) {
			m, pipe, stop := localModule(t, tc.index)
			defer stop()
			if !slices.Contains(m.EventTypes(), tc.kind) {
				t.Fatal("missing route")
			}
			const count = 1024
			events := make([]*core.SecurityEvent, count)
			now := time.Now().UTC()
			for i := range count {
				key := fmt.Sprintf("record-%d", i)
				d := map[string]any{}
				e := &core.SecurityEvent{Module: "fixture", Source: "offline-example", ID: caseID(i), Type: tc.kind, Timestamp: now,
					ObservationOnly: true, Severity: core.SeverityInfo, Details: d, SourceIP: fmt.Sprintf("2001:db8::%x", i+1)}
				if tc.kind == "file_modified" {
					d["path"], d["process_name"], d["entropy"] = "/example/notes/"+key+".txt", programs[i%len(programs)], 3.9+float64(i%10)*0.04
				} else {
					d["sender"], d["sender_domain"], d["message_id"] = fmt.Sprintf("team%d@example.invalid", i%32), "example.invalid", key
					d["subject"], d["body"] = "Weekly discussion "+key, fmt.Sprintf("Hi Sam, %s We can talk on Friday. Thanks, Jo. Reference %d.", jobs[i%len(jobs)], i)
				}
				events[i] = e
			}
			ledger, err := newCaseLedger(m.Name(), events)
			if err != nil {
				t.Fatal(err)
			}
			pipe.AddHandler(ledger.receive)
			for _, e := range events {
				if err := m.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
			}
			stop()
			var got outcome
			if err := ledger.finish(&got); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(got.Types)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SUPPLEMENT %s %s records=%d flagged=%d low_or_above=%d info=%d types=%s", m.Name(), tc.kind, count, got.Flagged, got.Alerts, got.Notices, b)
		})
	}
}
