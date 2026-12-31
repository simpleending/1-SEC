package runtime

// Evidence implements core.EvidenceReporter.
func (w *Watcher) Evidence() map[string]any {
	evidence := map[string]any{"process_monitor": w.ProcessMonitorStatus(), "file_integrity": w.FileIntegrityStatus()}
	if w.known != nil {
		evidence["known_bad_files"] = w.known.snapshot()
	}
	return evidence
}
