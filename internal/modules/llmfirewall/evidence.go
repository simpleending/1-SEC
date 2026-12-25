package llmfirewall

// Evidence implements core.EvidenceReporter.
func (f *Firewall) Evidence() map[string]any {
	return map[string]any{"enforcement_outcomes": f.OutcomeStatus()}
}
