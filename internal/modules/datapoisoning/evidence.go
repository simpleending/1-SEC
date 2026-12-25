package datapoisoning

// Evidence implements core.EvidenceReporter.
func (g *Guard) Evidence() map[string]any {
	return map[string]any{"dataset_lineage": g.LineageStats()}
}
