package network

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The address in a cloud or cluster audit log called that service. It must not
// be blocked here, however many of its calls look serious.
func TestCloudAuditRecordsDoNotScoreAnAddress(t *testing.T) {
	for name, audit := range map[string]bool{"audit log": true, "own computer": false} {
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		for range 60 {
			e := core.NewSecurityEvent("collector:cloud", "config_change", core.SeverityHigh, "")
			e.Source, e.SourceIP = "collector:cloud", "192.168.10.20"
			e.Details = map[string]any{"resource": "bucket"}
			if audit {
				e.Details["audit_record"] = true
			}
			finding, other := core.NewDerivedEvent(e, "cloud_posture", "finding", core.SeverityHigh, ""), core.NewDerivedEvent(e, "identity_monitor", "finding", core.SeverityHigh, "")
			finding.SourceIP, other.SourceIP = e.SourceIP, e.SourceIP
			for _, event := range []*core.SecurityEvent{e, finding, other} {
				if err := g.HandleEvent(event); err != nil {
					t.Fatal(err)
				}
			}
		}
		scored := 0
		for _, title := range cp.alertTitles() {
			if title == "Local IP Score Threshold Reached" {
				scored++
			}
		}
		if want := map[bool]int{true: 0, false: 1}[audit]; scored != want {
			t.Errorf("%s: %d score alerts, want %d", name, scored, want)
		}
		g.Stop()
	}
}
