package aiengine

import (
	"os"
	"strings"
)

// getStringSliceSetting extracts a []string from config settings.
// Supports both []string and []interface{} (from YAML unmarshaling).
func getStringSliceSetting(settings map[string]interface{}, key string) []string {
	val, ok := settings[key]
	if !ok {
		return nil
	}
	switch v := val.(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// collectAPIKeys gathers keys from config settings.
// Checks "gemini_api_key" (single) and "gemini_api_keys" (list).
// Also checks environment variables GEMINI_API_KEY, GEMINI_API_KEY_2, etc.
func collectAPIKeys(settings map[string]interface{}) []string {
	var keys []string

	// Single key from config
	if single := getStringSetting(settings, "gemini_api_key", ""); single != "" {
		keys = append(keys, single)
	}

	// Key list from config
	if list := getStringSliceSetting(settings, "gemini_api_keys"); len(list) > 0 {
		keys = append(keys, list...)
	}

	// Environment variables: GEMINI_API_KEY, GEMINI_API_KEY_2, GEMINI_API_KEY_3, GEMINI_API_KEY_4
	for _, envVar := range legacyGeminiEnv {
		if val := os.Getenv(envVar); val != "" {
			keys = append(keys, val)
		}
	}

	// Deduplicate
	seen := make(map[string]bool)
	unique := make([]string, 0, len(keys))
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k != "" && !seen[k] {
			seen[k] = true
			unique = append(unique, k)
		}
	}

	return unique
}
