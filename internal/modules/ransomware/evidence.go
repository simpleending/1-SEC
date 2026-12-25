package ransomware

// Evidence implements core.EvidenceReporter.
func (i *Interceptor) Evidence() map[string]any {
	return map[string]any{"canaries": i.CanaryStatus()}
}
