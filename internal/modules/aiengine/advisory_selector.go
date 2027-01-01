package aiengine

import (
	"errors"
	"strings"
)

var errAdvisorySelector = errors.New("unsupported advisory selector in ai_analysis_engine settings; use a documented selector")

// ValidateAdvisorySelectors prevents an unrecognized provider choice from
// falling through to the legacy engine. The settings envelope also carries
// unrelated legacy/module options; those are not treated as provider choices.
// Existing typed parsers still own each recognized block's exact spelling,
// field validation and exclusivity.
func ValidateAdvisorySelectors(settings map[string]any) error {
	names := []string{"openrouter", "openrouter_purposes", "direct_advisory", localAdvisoryPurposesKey, legacyGeminiSelector}
	var legacy bool
	for _, p := range localRuntimeProfiles {
		names = append(names, p.key)
	}
SETTINGS:
	for name, value := range settings {
		spelling := strings.ToLower(strings.TrimSpace(name))
		if name == alertExplainKey {
			continue // works next to every route; checked on its own
		}
		for _, known := range names {
			if spelling == known {
				if known == legacyGeminiSelector {
					enabled, ok := value.(bool)
					if name != known || !ok {
						return errors.New("legacy_gemini must be an explicit YAML boolean")
					}
					legacy = enabled
				}
				continue SETTINGS
			}
		}
		spelling = strings.ReplaceAll(spelling, "-", "_")
		switch spelling {
		case "provider", "providers", "ai_provider", "advisory_provider", "provider_routes", "local_advisory",
			"openai", "gemini", "anthropic", "deepseek":
			return errAdvisorySelector
		}
		for _, known := range append(names, alertExplainKey) {
			if closeAdvisorySpelling(spelling, known) {
				return errAdvisorySelector
			}
		}
		if extra, ok := value.(map[string]any); ok && looksLikeAdvisoryBlock(extra) {
			return errAdvisorySelector
		}
	}
	if legacy {
		for name := range settings {
			name = strings.ToLower(strings.TrimSpace(name))
			for _, known := range names {
				if name == known && name != legacyGeminiSelector {
					return errors.New("legacy_gemini cannot be combined with another AI route; select one mode")
				}
			}
		}
		return validateLegacyGeminiSettings(settings)
	}
	return nil
}

// A separator variation, single typo or adjacent transposition of a known
// selector indicates provider intent even if its associated value is null.
func closeAdvisorySpelling(short, long string) bool {
	if len(short) > len(long) {
		short, long = long, short
	}
	if len(long)-len(short) > 1 {
		return false
	}
	for j := 0; j < len(short); j++ {
		if short[j] == long[j] {
			continue
		}
		if len(short) != len(long) {
			return short[j:] == long[j+1:]
		}
		return short[j+1:] == long[j+1:] ||
			(j+1 < len(short) && short[j+1] == long[j] && short[j] == long[j+1] && short[j+2:] == long[j+2:])
	}
	return true
}

// Do not treat general extension settings such as "model" or "endpoint" as
// provider intent. Recognize the opt-in controls and typed route buckets.
func looksLikeAdvisoryBlock(extra map[string]any) bool {
	for key := range extra {
		switch key {
		case "confirm_external_advisory", "confirm_sanitized_external_advisory", "confirm_isolated_runtime",
			"confirm_zdr_only_policy_reviewed", "provider_slug":
			return true
		case "triage", "deep_analysis":
			if route, ok := extra[key].(map[string]any); ok {
				if route["provider"] != nil || route["provider_slug"] != nil || route["confirm_external_advisory"] != nil {
					return true
				}
			}
		}
	}
	return false
}
