package runtime

// Evidence implements core.EvidenceReporter.
func (w *Watcher) Evidence() map[string]any {
	return map[string]any{"process_monitor": w.ProcessMonitorStatus(), "file_integrity": w.FileIntegrityStatus()}
}
