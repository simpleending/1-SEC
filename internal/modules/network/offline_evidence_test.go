package network

import (
	"github.com/1sec-project/1sec/internal/core"
	"strings"
	"testing"
)

func TestOfflineEvidenceAddressEvidence(t *testing.T) {
	p := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, p)
	defer g.Stop()
	e := core.NewSecurityEvent("fixture", "offline_sample_address", core.SeverityInfo, "Documentation")
	e.SourceIP = "192.0.2.10"
	if err := g.HandleEvent(e); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.alertTitles(), "/"); got != "Special-Use Source Address" {
		t.Fatal(got)
	}
	if !g.ipReputation.IsMalicious(e.SourceIP) {
		t.Fatal("legacy classification changed")
	}
	g.ipReputation.AddMalicious(e.SourceIP)
	if g.ipReputation.match(e.SourceIP) != reputationListed {
		t.Fatal("list precedence changed")
	}
}
