package aicontainment

import (
	"context"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestInputEvidenceGrantMatching(t *testing.T) {
	c := New()
	p := core.NewAlertPipeline(zerolog.Nop(), 24)
	if err := c.Start(context.Background(), nil, p, &core.Config{}); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	makeEvent := func(kind, owner string) *core.SecurityEvent {
		e := core.NewSecurityEvent("fixture", kind, core.SeverityInfo, "calendar")
		e.Details = map[string]any{"tenant_id": owner, "agent_id": "calendar", "delegated_by": owner, "owner_id": owner, "purpose": "schedule", "grant_id": "grant", "policy_version": "1", "target": "desk", "action": "read", "tool": "calendar", "scopes": "read", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "attestation": "record", "attestation_verified": true}
		return e
	}
	for _, o := range []string{"east", "west"} {
		if err := c.HandleEvent(makeEvent("agent_identity_delegation", o)); err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range []string{"east", "west"} {
		if ok, _ := c.delegationTracker.matchAction(makeEvent("tool_call", o)); !ok {
			t.Fatal("lost context", o)
		}
	}
	for _, key := range []string{"tenant_id", "grant_id", "owner_id", "action", "tool", "purpose", "agent_id", "target", "policy_version"} {
		e := makeEvent("tool_call", "east")
		e.Details[key] = "different"
		if ok, _ := c.delegationTracker.matchAction(e); ok {
			t.Fatal("unmatched", key)
		}
	}
	scoped := makeEvent("agent_identity_delegation", "east")
	if c.handleIdentityDelegation(scoped) {
		t.Fatal("a scoped grant was passed to the unscoped tracker")
	}
	legacy := makeEvent("agent_identity_delegation", "local")
	delete(legacy.Details, "grant_id")
	delete(legacy.Details, "tenant_id")
	if !c.handleIdentityDelegation(legacy) {
		t.Fatal("legacy report not recognized")
	}
	legacy.ObservationOnly = true
	if c.handleIdentityDelegation(legacy) {
		t.Fatal("observation forwarded")
	}
	active := makeEvent("tool_call", "east")
	active.Details["action"] = "publish_calendar"
	if err := c.HandleEvent(active); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range p.GetAlerts(core.SeverityInfo, 24) {
		if a.Type == "delegation_verification_failed" && a.Metadata["parent_event_id"] == active.ID {
			found = true
			if !a.ObservationOnly || active.ObservationOnly {
				t.Fatal("invalid action authority")
			}
		}
	}
	if !found {
		t.Fatal("missing advisory")
	}
	e := makeEvent("agent_identity_delegation", "east")
	e.Details["expires_at"] = time.Now().Add(-time.Hour).Format(time.RFC3339)
	if err := c.HandleEvent(e); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.delegationTracker.matchAction(makeEvent("tool_call", "east")); ok || c.InputSummary().Last != core.InputStale {
		t.Fatal("expired grant")
	}
	if ok, _ := c.delegationTracker.matchAction(makeEvent("tool_call", "west")); !ok {
		t.Fatal("unrelated grant lost")
	}
}
