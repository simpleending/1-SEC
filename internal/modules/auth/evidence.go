package auth

// Evidence implements core.EvidenceReporter.
func (f *Fortress) Evidence() map[string]any {
	return map[string]any{"session_state": f.SessionStateStatus()}
}
