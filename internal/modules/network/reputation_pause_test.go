package network

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Every packet of an address must not become an alert of its own.
func TestOneAlertForAnAddressOnAList(t *testing.T) {
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	g.ipReputation.AddMalicious("45.9.148.7")
	visit := func(ip string) {
		e := core.NewSecurityEvent("test", "generic_request", core.SeverityInfo, "request")
		e.SourceIP = ip
		_ = g.HandleEvent(e)
	}
	for range 50 {
		visit("45.9.148.7")
		visit("198.18.0.9")
	}
	visit("198.18.0.10")
	n := map[string]int{}
	for _, title := range cp.alertTitles() {
		n[title]++
	}
	if n["Malicious IP Detected"] != 1 || n["Special-Use Source Address"] != 2 {
		t.Errorf("%v", n)
	}
}
