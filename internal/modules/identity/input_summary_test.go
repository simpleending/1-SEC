package identity

import (
	"context"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceReplacement(t *testing.T) {
	m := New()
	if err := m.Start(context.Background(), nil, nil, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	for _, x := range []struct{ tenant, principal string }{{"east", "original"}, {"west", "original"}, {"east", "replacement"}, {"east", "replacement"}} {
		e := core.NewSecurityEvent("directory", "service_account_activity", core.SeverityInfo, "read")
		e.Details = map[string]any{"account_id": "calendar", "principal_id": x.principal, "tenant_id": x.tenant, "action": "read", "resource": "events"}
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	m.svcAcctMon.mu.RLock()
	defer m.svcAcctMon.mu.RUnlock()
	if len(m.svcAcctMon.accounts) != 3 {
		t.Fatal("histories coalesced")
	}
}
