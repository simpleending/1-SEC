package ransomware

// Evidence implements core.EvidenceReporter.
func (i *Interceptor) Evidence() map[string]any {
	evidence := map[string]any{"canaries": i.CanaryStatus()}
	if i.documents != nil {
		evidence["documents"] = i.DocumentStatus()
	}
	if i.backups != nil {
		evidence["backups"] = map[string]any{"list": i.backups.snapshot()}
	}
	if shares := i.shares.snapshot(); shares.Changes > 0 {
		evidence["shares"] = shares
	}
	return evidence
}
