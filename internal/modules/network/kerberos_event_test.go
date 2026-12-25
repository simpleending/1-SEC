package network

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestKerberosEventsAreAnalysed(t *testing.T) {
	for encryption, want := range map[string]bool{"0x17": true, "aes256-cts-hmac-sha1-96": false} {
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		for range 6 {
			e := core.NewSecurityEvent("test", "kerberos_event", core.SeverityInfo, "ticket")
			e.SourceIP, e.DestIP = "10.0.0.7", "10.0.0.1"
			e.Details["ticket_type"], e.Details["encryption_type"], e.Details["service_name"] = "TGS", encryption, "MSSQLSvc/db1"
			if err := g.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		if got := strings.Contains(strings.Join(cp.alertTitles(), "\n"), "Kerberoast"); got != want {
			t.Errorf("%s: alert %v", encryption, got)
		}
		g.Stop()
	}
}
