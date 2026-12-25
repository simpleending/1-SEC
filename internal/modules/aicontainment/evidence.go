package aicontainment

// Evidence implements core.EvidenceReporter.
func (c *Containment) Evidence() map[string]any {
	return map[string]any{"role_policy": c.RolePolicyStatus()}
}
