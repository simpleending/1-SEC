package auth

import (
	"context"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestInputEvidenceSessionSeparation(t *testing.T) {
	p := core.NewAlertPipeline(zerolog.Nop(), 16)
	f := New()
	if err := f.Start(context.Background(), nil, p, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	for _, r := range []struct{ tenant, kind, ip string }{{"east", "login_success", "10.0.0.1"}, {"west", "login_success", "10.0.0.2"}, {"east", "session_activity", "10.0.0.1"}, {"west", "session_activity", "10.0.0.2"}} {
		e := core.NewSecurityEvent("reports", r.kind, core.SeverityInfo, "review")
		e.Details = map[string]any{"username": "staff", "tenant_id": r.tenant, "session_id": "fixture-reference", "auth_method": "passkey"}
		e.SourceIP = r.ip
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range p.GetAlerts(core.SeverityInfo, 16) {
		if a.Type == "session_hijack" || strings.Contains(a.Description, "fixture-reference") {
			t.Fatal("mixed session histories or exposed identifier")
		}
	}
	if f.sessionMon.sessions.Len() != 2 {
		t.Fatal("sessions were not scoped")
	}
}
