package main

func consoleProviders(snapshot *consoleProviderSnapshot) ([]consoleRow, string) {
	purpose, displayedScope := "", ""
	if snapshot != nil {
		purpose = snapshot.purpose.label()
	}
	rows := make([]consoleRow, 0, len(credentialProviders)+4)
	add := func(ref consoleProviderRef, id, label, availability, detail, keywords string) {
		hint := availability
		page := label + "  /  " + availability + "\n\n" +
			"Configuration: not checked\nConnection: not checked\nEffective model: not reported\n" +
			"No trusted status supplied.\n\n" + detail
		if purpose != "" {
			if report, ok := snapshot.rows[ref]; ok {
				summary, body, model := report.readout(ref, snapshot.purpose)
				displayedScope = purpose
				hint = summary
				keywords += " " + model
				page = label + "\nScope: " + purpose + " only.\n" + body + "\n\n" +
					"Host snapshot only; not refreshed here.\nCapability: " + availability + "\n" + detail
			}
		}
		page += consoleProviderSetupReadout(ref)
		page += "\n\nThis view reads no settings or keys. It sends nothing and cannot run an action."
		rows = append(rows, consoleRow{name: id, label: label, hint: hint, page: page, keywords: keywords})
	}
	for _, p := range credentialProviders {
		add(consoleProviderRef(p.id), string(p.id), p.label, p.state, p.detail, "")
	}
	for _, p := range []struct {
		ref                         consoleProviderRef
		id, label, detail, keywords string
	}{
		{consoleLlamaCPP, "llama-cpp", "llama.cpp", "One isolated Linux CPU check used llama.cpp b9415 with SmolLM2 360M. It does not verify this host.", "llama cpp"},
		{consoleOllama, "ollama", "Ollama", "The engine accepts this profile. Runtime compatibility remains unverified.", ""},
		{consoleLMStudio, "lm-studio", "LM Studio", "The engine accepts this profile. Runtime compatibility remains unverified.", ""},
		{consoleMLXLM, "mlx-lm", "MLX-LM (experimental)", "The engine accepts this experimental profile. Apple Silicon runtime compatibility remains unverified.", "mlx lm"},
	} {
		detail := p.detail + "\nOutside this console: 1sec setup --local-plan " + string(p.ref)
		add(p.ref, p.id, p.label, "Configuration guide", detail, "local "+string(p.ref)+" "+p.keywords)
	}
	return rows, displayedScope
}
