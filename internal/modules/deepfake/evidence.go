package deepfake

// Evidence implements core.EvidenceReporter.
func (s *Shield) Evidence() map[string]any {
	return map[string]any{"content_credentials": s.ContentCredentialStats(), "mail_checks": s.mailStats()}
}
