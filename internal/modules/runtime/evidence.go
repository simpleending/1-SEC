package runtime

// Evidence implements core.EvidenceReporter.
func (w *Watcher) Evidence() map[string]any {
	out := map[string]any{"process_monitor": w.ProcessMonitorStatus(), "file_integrity": w.FileIntegrityStatus()}
	if w.usb != nil {
		out["usb_watch"] = w.usb.snapshot()
	}
	return out
}
