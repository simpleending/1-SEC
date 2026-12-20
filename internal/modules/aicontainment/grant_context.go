package aicontainment

import (
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// A report is a claim. Only the trusted tool runner can authenticate a grant,
// check revocation and enforce admission. This cache only compares observations.
type grantKey struct {
	Agent string
	Scope core.ReportScope
}

type grantContext struct {
	ID, Owner, Purpose, Policy, Tool, Action, Target string
}

func grantFor(event *core.SecurityEvent) (grantKey, bool) {
	scope, ok := core.AdvisoryScope(event)
	id, _ := event.Details["agent_id"].(string)
	return grantKey{id, scope}, ok && strings.TrimSpace(id) != "" && len(id) <= 256 && id != "unknown"
}

func reportedContext(e *core.SecurityEvent) (grantContext, bool) {
	var c grantContext
	for _, p := range []struct {
		key string
		dst *string
	}{
		{"grant_id", &c.ID}, {"owner_id", &c.Owner}, {"purpose", &c.Purpose}, {"policy_version", &c.Policy},
		{"tool", &c.Tool}, {"action", &c.Action}, {"target", &c.Target},
	} {
		raw, ok := e.Details[p.key].(string)
		if !ok || raw == "" || len(raw) > 256 || strings.TrimSpace(raw) != raw {
			return grantContext{}, false
		}
		*p.dst = raw
	}
	return c, true
}

func (dt *DelegationChainTracker) matchAction(e *core.SecurityEvent) (bool, string) {
	key, ok := grantFor(e)
	if !ok {
		return false, "missing or inconsistent agent context"
	}
	context, complete := reportedContext(e)
	return dt.checkRecord(key, &context, complete)
}

func matchesScope(scopes, action string) bool {
	for _, item := range strings.Split(scopes, ",") {
		if action != "" && strings.TrimSpace(item) == action {
			return true
		}
	}
	return false
}
