package main

const consoleModelSetupGuide = `AI setup review [Reference]

Rules do not need AI. Start with 1sec setup --plan; that command is read-only.
Triage and Deep analysis need separate approvals. Local advisory uses one profile.

Review a specific path under /providers. Local runtimes use no provider key.
For a remote provider, only a named, enrolled local operator may add, replace
or remove a key through protected entry. A saved key is not a successful test.
Protected setup is not enabled here; do not enter keys in this console,
a browser, a command argument, or a settings file.

A provider check needs its own approval for this purpose and exact route.
Cloud checks also need reviewed privacy and spending limits. No automatic fallback;
rules stay independent of provider readiness, network failure, or budget.

Related: /rules-only, /local, /providers and /help. This review performs
no write, probe or provider connection.`

const consoleDirectPrereqs = "Triage: private source only. Deep analysis: no direct adapter is admitted.\n"

const consoleLocalPrereqs = "Use only an isolated, numeric loopback origin and approved local weights.\n" +
	"No provider key or cloud fallback. The plan does not test a connection.\n"

func consoleProviderSetupReadout(ref consoleProviderRef) string {
	var prereqs string
	switch ref {
	case consoleProviderRef(providerOpenRouter):
		prereqs = "Triage and Deep analysis need distinct scoped OpenRouter approvals.\n" +
			"Bind route, upstream, model, key revision, retention and spend before a check. A routed model is not a direct account."
	case consoleProviderRef(providerDeepSeek):
		prereqs = consoleDirectPrereqs + "Use a separate direct DeepSeek credential. A rolling alias is not a verified model."
	case consoleProviderRef(providerGemini):
		prereqs = consoleDirectPrereqs + "Use a separately reviewed direct Gemini project. Legacy Gemini configuration is separate."
	case consoleProviderRef(providerAnthropic):
		prereqs = consoleDirectPrereqs + "Use a direct Anthropic account, not an OpenRouter key."
	case consoleProviderRef(providerOpenAI):
		prereqs = consoleDirectPrereqs + "Use a direct OpenAI API account, not a ChatGPT or Codex sign-in."
	case consoleLlamaCPP:
		prereqs = consoleLocalPrereqs + "llama.cpp requires reviewed, preloaded local weights and an exact alias."
	case consoleOllama:
		prereqs = consoleLocalPrereqs + "Ollama requires an exact installed model tag; no latest or cloud alias. Verify egress is blocked."
	case consoleLMStudio:
		prereqs = consoleLocalPrereqs + "LM Studio requires a preloaded local model with auto-loading and downloads off."
	case consoleMLXLM:
		prereqs = consoleLocalPrereqs + "Experimental; Apple Silicon candidate. Use the preloaded default_model alias. It is not exact model evidence."
	}
	if prereqs == "" {
		return ""
	}
	return "\n\nSETUP REVIEW\n" + prereqs
}
