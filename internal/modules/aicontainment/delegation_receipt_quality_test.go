package aicontainment

import (
	"context"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
	"testing"
)

// A sparse inventory row and an explicitly invalid grant are distinct. Neither
// is admitted; the test installs no provider, transport, receiver or executor.
func TestDelegationReportQuality(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fields      map[string]interface{}
		receiptOnly bool
	}{
		{"no fields", map[string]interface{}{}, true},
		{"only identity", map[string]interface{}{"agent_id": "calendar", "tenant_id": "studio"}, true},
		{"explicit but empty expiry", map[string]interface{}{"agent_id": "calendar", "expires_at": ""}, false},
		{"explicit but unparseable expiry", map[string]interface{}{"agent_id": "calendar", "expires_at": "Friday"}, false},
		{"unrecognized receipt field", map[string]interface{}{"agent_id": "calendar", "future_grant_field": "value"}, false},
		{"explicit negative attestation", map[string]interface{}{"agent_id": "calendar", "attestation_verified": false}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			p := core.NewAlertPipeline(zerolog.Nop(), 16)
			if err := c.Start(context.Background(), nil, p, &core.Config{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := c.Stop(); err != nil {
					t.Error(err)
				}
			})
			e := core.NewSecurityEvent("fixture", "agent_identity_delegation", core.SeverityInfo, "calendar sync")
			e.Details = tc.fields
			if c.handleIdentityDelegation(e) {
				t.Fatal("incomplete grant passed downstream")
			}
			if granted, _ := c.delegationTracker.HasValidDelegation("calendar"); granted {
				t.Fatal("incomplete record authorized a grant")
			}
			if e.ObservationOnly {
				t.Fatal("source event mutated")
			}
			alerts := p.GetAlerts(core.SeverityInfo, 16)
			if tc.receiptOnly {
				if len(alerts) != 1 || alerts[0].Type != "delegation_evidence_missing" || !alerts[0].ObservationOnly || alerts[0].Severity != core.SeverityInfo {
					t.Fatalf("expected one advisory receipt; got %v", alerts)
				}
			} else {
				for _, a := range alerts {
					if a.Type == "delegation_evidence_missing" {
						t.Fatal("explicit invalid claim misclassified as absent")
					}
				}
				found := false
				for _, a := range alerts {
					if a.Type == "delegation_verification_failed" && a.Severity == core.SeverityHigh {
						found = true
					}
				}
				if !found {
					t.Fatal("explicit invalid grant lost the existing expiry finding")
				}
			}
		})
	}
}
