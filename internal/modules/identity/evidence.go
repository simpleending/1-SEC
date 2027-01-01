package identity

// Evidence implements core.EvidenceReporter.
func (m *Monitor) Evidence() map[string]any {
	return map[string]any{"account_lifecycle": m.LifecycleStatus(), "service_account_memory": m.ServiceAccountMemoryStatus()}
}
