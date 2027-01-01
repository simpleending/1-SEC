package ransomware

// Evidence implements core.EvidenceReporter.
func (i *Interceptor) Evidence() map[string]any {
	evidence := map[string]any{"canaries": i.CanaryStatus()}
	if i.documents != nil {
		evidence["documents"] = i.DocumentStatus()
	}
	return evidence
}
