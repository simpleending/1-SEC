package quantumcrypto

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// A server is named once a day, but not when it gets worse or for only one of
// two customers.
func TestOldTLSIsToldAgainWhenItMatters(t *testing.T) {
	var alerts []string
	p := core.NewAlertPipeline(zerolog.Nop(), 100)
	p.AddHandler(func(a *core.Alert) {
		if a.Type == "weak_tls_version" {
			alerts = append(alerts, a.Severity.String())
		}
	})
	m := New()
	if err := m.Start(t.Context(), nil, p, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	hello := func(from, version, tenant string) int {
		alerts = nil
		e := core.NewSecurityEvent("test", "tls_handshake", core.SeverityInfo, "")
		e.SourceIP, e.DestIP = from, "10.0.0.9"
		e.Details["tls_version"], e.Details["server_name"] = version, "shop"
		if tenant != "" {
			e.Details["tenant_id"] = tenant
		}
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return len(alerts)
	}
	for i, c := range []struct {
		from, version, tenant string
		want                  int
	}{
		{"10.0.0.5", "TLS1.0", "", 1},
		{"10.0.0.6", "TLS1.0", "", 0},
		{"203.0.113.5", "TLS1.0", "", 1}, // now from the internet
		{"203.0.113.6", "TLS1.0", "", 0},
		{"203.0.113.5", "TLS1.0", "a", 1},
		{"203.0.113.5", "TLS1.0", "b", 1},
	} {
		if got := hello(c.from, c.version, c.tenant); got != c.want {
			t.Errorf("%d %+v: %d alerts", i, c, got)
		}
	}
}
