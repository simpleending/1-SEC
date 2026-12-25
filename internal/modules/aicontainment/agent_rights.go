package aicontainment

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// wideRight covers everything, or everything of one kind.
var wideRight = regexp.MustCompile(`(?i)^\*$|[:./]\*$|^\*[:./]|(^|[:._/-])(admin|administrator|root|owner|superuser|sudo|full[_-]?(access|control)|god[_-]?mode)($|[:._/-])|\.(readwrite|manage)\.all$`)

// holds is true when the parent has this right, or one that covers it.
func holds(parent []string, right string) bool {
	right = strings.ToLower(right)
	for _, have := range parent {
		have = strings.ToLower(have)
		if have == right || have == "*" || have == "*:*" || strings.HasSuffix(have, ":*") && strings.HasPrefix(right, have[:len(have)-1]) {
			return true
		}
	}
	return false
}

// checkHelperRights reports a helper that gets more than its creator was ever
// reported to hold.
func (c *Containment) checkHelperRights(event *core.SecurityEvent, agentID, parentID string, capabilities []string) {
	if len(capabilities) > 200 {
		capabilities = capabilities[:200]
	}
	parent, known := c.rights.Get(parentID)
	if agentID != "" && len(capabilities) > 0 {
		c.rights.Add(agentID, slices.Clone(capabilities))
	}
	if parentID == "" {
		return
	}
	var more, wide []string
	for _, right := range capabilities {
		if known && holds(parent, right) {
			continue
		}
		if known {
			more = append(more, right)
		}
		if wideRight.MatchString(right) {
			wide = append(wide, right)
		}
	}
	severity, list, why := core.SeverityHigh, wide, "which the creator was never reported to hold"
	switch {
	case known && len(wide) > 0:
	case known && len(more) > 0:
		severity, list, why = core.SeverityMedium, more, "which the creator does not have"
	case len(wide) > 0:
		severity, why = core.SeverityMedium, "and nothing shows that the creator has such rights itself"
	default:
		return
	}
	c.raiseAlert(event, severity,
		"Helper Agent Got Wider Rights Than Its Creator",
		fmt.Sprintf("Agent %q created helper %q with %s, %s. Remove the helper or cut its rights, and check what it did. MITRE ATT&CK T1098, T1548.", parentID, agentID, truncate(strings.Join(list, ", "), 200), why),
		"agent_rights_escalation")
}

// checkRanUnauthorized reports a step that ran although the record says it was
// not allowed. Calls that wait for a person are judged with the approval record.
func (c *Containment) checkRanUnauthorized(event *core.SecurityEvent) {
	if !no(event, "authorized") || !(yes(event, "executed") || yes(event, "success")) || no(event, "executed") {
		return
	}
	what := cmp.Or(getStringDetail(event, "action"), getStringDetail(event, "tool_name"), getStringDetail(event, "tool"), event.Type)
	agentID := getStringDetail(event, "agent_id")
	c.raiseAlert(event, core.SeverityCritical,
		"Agent Step Ran Although It Was Not Allowed",
		fmt.Sprintf("Agent %q ran %q with rights %s although the record says it was not authorized. Stop the agent, take back its tokens and undo what it did. MITRE ATT&CK T1078, T1548.", agentID, what, truncate(core.DetailList(event, "scopes", ", "), 200)),
		"agent_ran_unauthorized")
}
