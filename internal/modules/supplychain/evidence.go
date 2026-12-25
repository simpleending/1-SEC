package supplychain

// Evidence implements core.EvidenceReporter.
func (s *Sentinel) Evidence() map[string]any {
	return map[string]any{"build_provenance": s.ProvenanceStats()}
}
