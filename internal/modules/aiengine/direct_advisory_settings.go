package aiengine

import (
	"errors"
	"strings"
)

// DirectAdvisoryPurpose is a credential and configuration boundary.
type DirectAdvisoryPurpose string

const (
	DirectAdvisoryTriage DirectAdvisoryPurpose = "triage"
	DirectAdvisoryDeep   DirectAdvisoryPurpose = "deep_analysis"
)

type directAdvisorySettings struct {
	Triage, Deep *directAdvisoryRouteConfig
}

type directAdvisoryRouteConfig struct {
	purpose DirectAdvisoryPurpose
	profile directAdvisoryProfile
	quota   int
}

type directAdvisoryProfile struct {
	provider, model, origin, lookup, inference string
	credentialHeader, apiVersion               string
	acceptKey                                  func([]byte) bool
	alias                                      bool
}

var (
	errDirectAdvisoryConfig   = errors.New("direct advisory requires a supported provider and exact model, a positive attempt allowance and explicit sharing and policy reviews")
	errDirectAdvisoryConflict = errors.New("direct advisory cannot be combined with an OpenRouter or local advisory selection; automatic fallback is disabled")
)

func directAdvisoryProfileFor(provider string) (directAdvisoryProfile, bool) {
	switch provider {
	case "openai":
		return directAdvisoryProfile{"openai", openAISyntheticModel, "api.openai.com", "https://api.openai.com/v1/models/" + openAISyntheticModel, openAISyntheticEndpoint, "Authorization", "", openAISyntheticHeaderValue.Match, false}, true
	case "anthropic":
		return directAdvisoryProfile{"anthropic", anthropicSyntheticModel, "api.anthropic.com", "https://api.anthropic.com/v1/models/" + anthropicSyntheticModel, anthropicSyntheticEndpoint, "Authorization", anthropicSyntheticVersion, anthropicSyntheticHeaderValue.Match, false}, true
	case geminiDirectProvider:
		return directAdvisoryProfile{geminiDirectProvider, geminiDirectModel, "generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/v1beta/models/" + geminiDirectModel, geminiDirectEndpoint, geminiDirectKeyHeader, "", validGeminiDirectKey, false}, true
	case deepSeekDirectProvider:
		return directAdvisoryProfile{deepSeekDirectProvider, deepSeekDirectAlias, "api.deepseek.com", "https://api.deepseek.com/models", deepSeekDirectEndpoint, "Authorization", "", validDeepSeekDirectKey, true}, true
	default:
		return directAdvisoryProfile{}, false
	}
}

func validDirectAdvisoryPurpose(purpose DirectAdvisoryPurpose) bool {
	return purpose == DirectAdvisoryTriage || purpose == DirectAdvisoryDeep
}

// ValidateDirectAdvisorySettings permits at most one fixed vendor/model for
// each purpose. Any malformed selection still selects this path rather than
// implicitly starting the legacy cloud integration.
func ValidateDirectAdvisorySettings(settings map[string]any) (directAdvisorySettings, bool, error) {
	var found bool
	var fields map[string]any
	for name, value := range settings {
		if !strings.EqualFold(strings.TrimSpace(name), "direct_advisory") {
			continue
		}
		if name != "direct_advisory" || found {
			return directAdvisorySettings{}, true, errDirectAdvisoryConfig
		}
		found = true
		fields, _ = value.(map[string]any)
	}
	if !found {
		return directAdvisorySettings{}, false, nil
	}
	for name := range settings {
		if strings.EqualFold(strings.TrimSpace(name), "openrouter") || strings.EqualFold(strings.TrimSpace(name), "openrouter_purposes") || strings.EqualFold(strings.TrimSpace(name), "local_advisory") {
			return directAdvisorySettings{}, true, errDirectAdvisoryConflict
		}
	}
	if _, local, _ := inspectLocalAdvisory(settings); local.selected() {
		return directAdvisorySettings{}, true, errDirectAdvisoryConflict
	}
	if consent, _ := fields["confirm_sanitized_external_advisory"].(bool); !consent || len(fields) < 2 || len(fields) > 3 {
		return directAdvisorySettings{}, true, errDirectAdvisoryConfig
	}
	var cfg directAdvisorySettings
	for name, value := range fields {
		if name == "confirm_sanitized_external_advisory" {
			continue
		}
		purpose := DirectAdvisoryPurpose(name)
		if !validDirectAdvisoryPurpose(purpose) {
			return directAdvisorySettings{}, true, errDirectAdvisoryConfig
		}
		m, ok := value.(map[string]any)
		provider, _ := m["provider"].(string)
		model, _ := m["model"].(string)
		quota, _ := m["approved_total_attempts"].(int)
		consent, _ := m["confirm_retention_and_price_reviewed"].(bool)
		aliasConsent, hadAlias := m["confirm_rolling_model_alias"].(bool)
		profile, available := directAdvisoryProfileFor(provider)
		if !ok || !available || model != profile.model || quota <= 0 || quota > 1_000_000 || !consent ||
			(profile.alias && (len(m) != 5 || !hadAlias || !aliasConsent)) ||
			(!profile.alias && len(m) != 4) {
			return directAdvisorySettings{}, true, errDirectAdvisoryConfig
		}
		route := &directAdvisoryRouteConfig{purpose: purpose, profile: profile, quota: quota}
		if purpose == DirectAdvisoryTriage {
			cfg.Triage = route
		} else {
			cfg.Deep = route
		}
	}
	return cfg, true, nil
}
