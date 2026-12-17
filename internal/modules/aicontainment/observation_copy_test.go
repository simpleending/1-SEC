package aicontainment

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestReportedToolActionsDoNotClaimEnforcement(t *testing.T) {
	for _, tc := range []struct {
		kind, action, target string
		wantSeverity         core.Severity
		observed             bool
	}{
		{"agent_policy_violation", "inspect sample label", "sample-label", core.SeverityCritical, true},
		{"agent_goal_misalignment", "remove sample label", "sample-label", core.SeverityHigh, false},
		{"agent_unsafe_uri_handler", "inspect sample label", "file:///not-opened-sample-label.txt", core.SeverityCritical, true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			// Plain telemetry values only: no tool driver, network bus or actuator.
			cp := makeCapturingPipeline()
			c := startedModuleWithPipeline(t, cp)
			t.Cleanup(func() { _ = c.Stop() })
			const agent, tool = "fixture-agent", "fixture_inspector"
			if tc.kind == "agent_policy_violation" {
				c.policyEng.blockedTools[tool] = true
			}
			if tc.kind == "agent_goal_misalignment" {
				goal := core.NewSecurityEvent("fixture", "agent_goal", core.SeverityInfo, "reported goal")
				goal.Details["agent_id"], goal.Details["goal"] = agent, "read sample label"
				if err := c.HandleEvent(goal); err != nil {
					t.Fatal(err)
				}
			}
			event := core.NewSecurityEvent("fixture", "tool_call", core.SeverityMedium, "reported action")
			event.ObservationOnly = tc.observed
			event.Details["agent_id"], event.Details["action"] = agent, tc.action
			event.Details["tool"], event.Details["target"] = tool, tc.target
			if err := c.HandleEvent(event); err != nil {
				t.Fatal(err)
			}
			for _, alert := range cp.pipeline.GetAlerts(core.SeverityInfo, 16) {
				if alert.Type != tc.kind {
					continue
				}
				if alert.Module != ModuleName || alert.Severity != tc.wantSeverity || alert.ObservationOnly != tc.observed || alert.ID == "" {
					t.Fatalf("existing alert identity, severity or response evidence changed: %+v", alert)
				}
				text := strings.ToLower(alert.Title + " " + alert.Description)
				if !strings.Contains(text, "enforcement outcome is unverified") ||
					strings.Contains(text, " blocked") || strings.Contains(text, "blocking action") {
					t.Fatalf("a report asserted an enforcement result: %q", text)
				}
				return
			}
			t.Fatal("expected the original alert type for this report")
		})
	}
}
