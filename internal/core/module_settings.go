package core

import (
	"fmt"
	"math"
	"strings"
)

// PositiveSetting reads an optional number. YAML gives 30 as a whole number and
// 2.5 as a fraction; both are accepted. Zero, negative and other values are not.
func PositiveSetting(settings map[string]any, key string) (float64, bool) {
	var n float64
	switch v := settings[key].(type) {
	case int:
		n = float64(v)
	case int64:
		n = float64(v)
	case float64:
		n = v
	}
	return n, n > 0 && n <= math.MaxInt32
}

// TextListSetting reads an optional list of names.
func TextListSetting(settings map[string]any, key string) ([]string, error) {
	raw, set := settings[key]
	if !set {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > maxDigestSettings {
		return nil, fmt.Errorf("%s must list 1 to %d names", key, maxDigestSettings)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, _ := item.(string)
		if text = strings.TrimSpace(text); text == "" {
			return nil, fmt.Errorf("%s: every entry must be quoted text", key)
		}
		out = append(out, text)
	}
	return out, nil
}

// TextMapSetting reads an optional map of names to text.
func TextMapSetting(settings map[string]any, key string) (map[string]string, error) {
	raw, set := settings[key]
	if !set {
		return nil, nil
	}
	entries, ok := raw.(map[string]any)
	if !ok || len(entries) == 0 || len(entries) > maxDigestSettings {
		return nil, fmt.Errorf("%s must list 1 to %d names, each with a value", key, maxDigestSettings)
	}
	out := make(map[string]string, len(entries))
	for name, value := range entries {
		text, ok := value.(string)
		if !ok || strings.TrimSpace(name) == "" || text == "" {
			return nil, fmt.Errorf("%s: %q needs quoted text", key, name)
		}
		out[name] = text
	}
	return out, nil
}
