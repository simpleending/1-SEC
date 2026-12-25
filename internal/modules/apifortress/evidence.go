package apifortress

// Evidence implements core.EvidenceReporter.
func (f *Fortress) Evidence() map[string]any {
	return map[string]any{"request_checks": f.VerificationStats(), "enforcement_outcomes": f.OutcomeStatus()}
}
