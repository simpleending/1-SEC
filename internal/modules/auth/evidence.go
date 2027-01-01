package auth

// Evidence implements core.EvidenceReporter.
func (f *Fortress) Evidence() map[string]any {
	return map[string]any{"session_state": f.SessionStateStatus(), "sign_in_history": f.SignInHistoryStatus(), "leaked_passwords": f.leaked.status()}
}
