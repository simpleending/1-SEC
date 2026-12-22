package core

import (
	"fmt"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func BenchmarkActivityReport(b *testing.B) {
	for _, mode := range []string{"unchanged", "updated"} {
		b.Run(mode, func(b *testing.B) {
			c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
			add := func(n int) {
				e := activityFixture([]string{"network_flow", "process_start"}[n%2])
				label := fmt.Sprintf("example-%d", n/2)
				e.RequestID = label
				e.Details["session_id"] = label
				e.Details["principal_id"] = "operator"
				e.Details["process_id"] = fmt.Sprint(n/2 + 1)
				c.Observe(e)
			}
			for n := 0; n < activityLimit; n++ {
				add(n)
			}
			if s := c.Status().Activity; s.Total != 6144 || len(s.Groups) != 32 {
				b.Fatal(s.Total, len(s.Groups))
			}
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				if mode == "updated" {
					add(n + activityLimit)
				}
				if len(c.Status().Activity.Groups) != 32 {
					b.Fatal("lost groups")
				}
			}
		})
	}
}

func TestActivitySnapshotPriorityAndIsolation(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	now := time.Now()
	c.activity.now = func() time.Time { return now }
	var first *SecurityEvent
	for n := 0; n < 40; n++ {
		for _, kind := range []string{"process_start", "network_flow"} {
			e := activityFixture(kind)
			e.Details["process_id"] = fmt.Sprint(n + 1)
			if first == nil {
				first = e
			}
			c.Observe(e)
		}
	}
	before := c.Status().Activity
	if before.Total != 40 || len(before.Groups) != 32 || before.Groups[0].Sequences[0] != 80 {
		t.Fatal(before)
	}
	a := NewAlert(first, "office", "calendar")
	c.Ingest(a)
	s := c.Status().Activity
	if len(s.Groups) != 32 || s.Groups[0].Sequences[0] != 2 || s.Groups[1].Sequences[0] != 80 {
		t.Fatal(s)
	}
	s.Groups[0].Kinds[0] = "edited"
	s.Groups[0].AlertIDs[0] = "edited"
	s.Groups[0].Sequences[0] = 99
	c.Observe(first)
	c.Observe(NewSecurityEvent("office", "process_start", SeverityInfo, "missing scope"))
	fresh := c.Status().Activity
	if fresh.Groups[0].AlertIDs[0] != a.ID || fresh.Groups[0].Kinds[0] != "network" || fresh.Groups[0].Sequences[0] != 2 || fresh.Duplicates != 1 || fresh.Missing != 1 {
		t.Fatal(fresh)
	}
	now = now.Add(activityWindow)
	if s := c.Status().Activity; s.Retained != 0 || s.Total != 0 {
		t.Fatal(s)
	}
}
