package datapoisoning

// Evidence implements core.EvidenceReporter.
func (g *Guard) Evidence() map[string]any {
	out := map[string]any{"dataset_lineage": g.LineageStats(), "model_files": g.modelFiles.stats()}
	if g.webContentTracker != nil {
		out["model_outputs"], out["tracked_names"] = g.driftMonitor.stats(), g.trackedNames()
	}
	return out
}
