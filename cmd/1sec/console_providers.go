package main

func consoleProviders(snapshot *consoleProviderSnapshot) ([]consoleRow, string) {
	if snapshot == nil || snapshot.purpose.label() == "" {
		return nil, ""
	}
	var rows []consoleRow
	for _, p := range []struct {
		ref       consoleProviderRef
		id, label string
	}{
		{consoleProviderRef(providerGemini), "gemini", "Google Gemini"},
		{consoleLlamaCPP, "llama-cpp", "llama.cpp"},
		{consoleProviderRef(providerOpenRouter), "openrouter", "OpenRouter"},
	} {
		// Display admission is a host capability, not a successful status
		// report, a configured alias, or evidence from another purpose.
		if _, ok := snapshot.admitted[p.ref]; !ok {
			continue
		}
		if !consoleProviderUsesPurpose(p.ref, snapshot.purpose) {
			continue
		}
		report := snapshot.rows[p.ref]
		hint, detail, model := report.readout(p.ref, snapshot.purpose)
		instruction := "Open the approved setup on the host to update or refresh this snapshot."
		// Advice may not promote stale, invalid, or mismatched raw state.
		// Match the already-validated presentation only when it was fresh.
		if report.freshness == consoleFreshAtCapture {
			switch hint {
			case "Invalid credentials reported":
				instruction = "Check the approved service’s credentials, then take a fresh status snapshot."
			case "Unavailable in snapshot":
				instruction = "Check the configured runtime or network on the host, then retry there."
			case "Settings unavailable":
				instruction = "Check the local settings on the host, then take a fresh status snapshot."
			case "Budget exhausted at capture":
				instruction = "Review the approved usage limit before retrying on the host."
			}
		}
		page := p.label + "\nScope: " + snapshot.purpose.label() + " only.\n" + detail +
			"\n\n" + instruction + "\nHost snapshot only; not refreshed here." +
			"\nThis view reads no settings or keys. It sends nothing and cannot run an action."
		rows = append(rows, consoleRow{name: p.id, label: p.label, hint: hint, page: page, keywords: model})
	}
	if len(rows) == 0 {
		return nil, ""
	}
	return rows, snapshot.purpose.label()
}

func consoleProviderUsesPurpose(ref consoleProviderRef, purpose consoleProviderPurpose) bool {
	switch ref {
	case consoleProviderRef(providerGemini):
		return purpose == consolePurposeTriage || purpose == consolePurposeDeepAnalysis
	case consoleLlamaCPP, consoleProviderRef(providerOpenRouter):
		return purpose == consolePurposeAdvisory
	default:
		return false
	}
}
