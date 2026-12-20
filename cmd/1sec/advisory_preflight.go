package main

import "github.com/1sec-project/1sec/internal/modules/aiengine"

// Match the typed selection order used before engine startup, but inspect
// configuration only. It does not contact a provider or verify a runtime.
func classifyAdvisoryPreflight(settings map[string]any) (check, summary string, err error) {
	if err := aiengine.ValidateAdvisorySelectors(settings); err != nil {
		return "ai_settings", "", err
	}
	if selected, err := aiengine.ValidatePurposeAdvisorySettings(settings); selected {
		return "scoped_ai_settings", "Scoped AI advisory settings valid; credentials and runtimes not checked", err
	}
	if _, selected, err := aiengine.ValidateOpenRouterAdvisorySettings(settings); selected {
		return "openrouter_ai_settings", "OpenRouter advisory settings valid; managed credential and runtime not checked", err
	}
	if selected, err := aiengine.ValidateLocalAdvisorySettings(settings); selected {
		return "local_ai_settings", "Local AI advisory configured; runtime not probed", err
	}
	summary, err = aiengine.LegacyGeminiPreflight(settings)
	return "ai_keys", summary, err
}
