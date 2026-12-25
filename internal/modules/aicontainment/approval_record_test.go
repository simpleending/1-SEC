package aicontainment

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestActionThatNeededApprovalAndNamesNone(t *testing.T) {
	for _, tc := range []struct {
		name    string
		details map[string]any
		want    string
	}{
		{"no record", map[string]any{"executed": true}, "agent_unrecorded_approval"},
		{"refused", map[string]any{"executed": true, "approval_status": "pending"}, "approval_bypass"},
		{"refusal beats a name", map[string]any{"executed": true, "authorized": false, "approved_by": "j.doe"}, "approval_bypass"},
		{"named approver", map[string]any{"executed": true, "approved_by": "j.doe"}, ""},
		{"approval number", map[string]any{"executed": true, "approval_id": "APR-7"}, ""},
		{"empty approver", map[string]any{"executed": true, "approved_by": "none"}, "agent_unrecorded_approval"},
		{"still waiting", map[string]any{"executed": false}, ""},
	} {
		cp := makeCapturingPipeline()
		c := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("test", "agent_action", core.SeverityInfo, "action")
		e.Details["agent_id"], e.Details["action"], e.Details["approval_required"] = "a1", "approve_payment", true
		for k, v := range tc.details {
			e.Details[k] = v
		}
		if err := c.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"agent_unrecorded_approval", "approval_bypass"} {
			if cp.hasAlertType(kind) != (kind == tc.want) {
				t.Errorf("%s: %s", tc.name, kind)
			}
		}
		_ = c.Stop()
	}
}
