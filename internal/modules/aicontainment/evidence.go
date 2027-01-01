package aicontainment

// Evidence implements core.EvidenceReporter.
func (c *Containment) Evidence() map[string]any {
	evidence := map[string]any{"role_policy": c.RolePolicyStatus()}
	if view := c.Agents("", ""); len(view.Sessions)+len(view.Pauses) > 0 || view.Problem != "" {
		agents := map[string]any{"sessions": len(view.Sessions), "sessions_forgotten": view.Forgotten, "paused": len(view.Pauses)}
		missed := 0
		for _, s := range view.Sessions {
			missed += s.Missed
		}
		agents["calls_not_reported"] = missed
		if view.Problem != "" {
			agents["problem"] = view.Problem
		}
		evidence["agents"] = agents
	}
	if status := c.AssistantCheckStatus(); status != nil {
		evidence["assistant_check"] = status
	}
	return evidence
}
