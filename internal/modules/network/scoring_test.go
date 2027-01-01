package network

import (
	"testing"
	"testing/synctest"

	"github.com/1sec-project/1sec/internal/core"
)

// Somebody who mistypes a password on a website with errors is no attacker.
func TestPlainRecordsDoNotScoreAnAddress(t *testing.T) {
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	for range 40 {
		for module, kind := range map[string]string{"authlog": "auth_failure", "nginx": "http_response", "shop": "login_failure"} {
			e := core.NewSecurityEvent(module, kind, core.SeverityMedium, "")
			e.SourceIP = "203.0.113.20"
			if err := g.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, a := range cp.ofType("dynamic_ip_block") {
		t.Errorf("blocked: %s", a.Description)
	}
}

// A flood comes from everywhere. The next visitor is not to blame.
func TestFloodNamesNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the clock stands still, however slow the computer is
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		defer g.Stop()
		for range g.rateLimiter.DDoSThreshold() + 200 {
			e := core.NewSecurityEvent("nginx", "http_request", core.SeverityInfo, "")
			e.SourceIP = "203.0.113.20"
			if err := g.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		found := cp.ofType("ddos")
		if len(found) != 1 || !found[0].ObservationOnly || found[0].Metadata["source_ip"] != nil && found[0].Metadata["source_ip"] != "" {
			t.Errorf("%d alerts about the flood: %+v", len(found), found)
		}
	})
}
