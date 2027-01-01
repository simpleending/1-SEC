package quantumcrypto

// Evidence implements core.EvidenceReporter.
func (m *Monitor) Evidence() map[string]any {
	return map[string]any{"cbom": m.CBOMStatus(), "scan": m.CryptoScanStatus()}
}
