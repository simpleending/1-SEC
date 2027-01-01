package injection

// Evidence implements core.EvidenceReporter.
func (s *Shield) Evidence() map[string]any {
	return map[string]any{"enforcement_outcomes": s.OutcomeStatus(), "exceptions": s.exceptions.Status()}
}
