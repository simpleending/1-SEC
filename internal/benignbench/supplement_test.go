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
			flags, notices, alerts := 0, 0, 0
			types := map[string]int{}
			pipe.AddHandler(func(a *core.Alert) {
				types[a.Severity.String()+"/"+a.Type]++
				if a.Severity >= core.SeverityLow {
					alerts++
				} else {
					notices++
				}
			})
			now := time.Now().UTC()
			for i := range count {
				key := fmt.Sprintf("record-%d", i)
				d := map[string]any{}
				e := &core.SecurityEvent{Module: "fixture", Source: "offline-example", ID: key, Type: tc.kind, Timestamp: now,
					ObservationOnly: true, Severity: core.SeverityInfo, Details: d, SourceIP: fmt.Sprintf("2001:db8::%x", i+1)}
				if tc.kind == "file_modified" {
					d["path"], d["process_name"], d["entropy"] = "/example/notes/"+key+".txt", programs[i%len(programs)], 3.9+float64(i%10)*0.04
				} else {
					d["sender"], d["sender_domain"], d["message_id"] = fmt.Sprintf("team%d@example.invalid", i%32), "example.invalid", key
					d["subject"], d["body"] = "Weekly discussion "+key, fmt.Sprintf("Hi Sam, %s We can talk on Friday. Thanks, Jo. Reference %d.", jobs[i%len(jobs)], i)
				}
				prev := alerts
				if err := m.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
				if alerts != prev {
					flags++
				}
			}
			b, err := json.Marshal(types)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SUPPLEMENT %s %s records=%d flagged=%d low_or_above=%d info=%d types=%s", m.Name(), tc.kind, count, flags, alerts, notices, b)
		})
	}
}
