package apifortress

// Evidence implements core.EvidenceReporter.
func (f *Fortress) Evidence() map[string]any {
	return map[string]any{"response_header_inputs": f.responseHeaders.InputSummary(), "request_checks": f.VerificationStats(), "enforcement_outcomes": f.OutcomeStatus(), "exceptions": f.exceptions.Status(), "flows": f.flows.status()}
}
