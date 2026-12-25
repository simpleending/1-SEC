package core

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const maxDigestSettings = 4096

// DigestSettings reads an optional map such as {name: sha256} or {name: [sha256, ...]}.
func DigestSettings(settings map[string]any, key string) (map[string][]string, error) {
	raw, set := settings[key]
	if !set {
		return nil, nil
	}
	entries, ok := raw.(map[string]any)
	if !ok || len(entries) == 0 || len(entries) > maxDigestSettings {
		return nil, fmt.Errorf("%s must list 1 to %d names, each with a SHA-256 value", key, maxDigestSettings)
	}
	out := make(map[string][]string, len(entries))
	for name, value := range entries {
		values, many := value.([]any)
		if !many {
			values = []any{value}
		}
		for _, v := range values {
			text, _ := v.(string)
			digest, ok := SHA256Text(text)
			if !ok {
				return nil, fmt.Errorf("%s: %q needs a quoted SHA-256 value of 64 hexadecimal characters", key, name)
			}
			out[name] = append(out[name], digest)
		}
		if strings.TrimSpace(name) == "" || len(out[name]) == 0 {
			return nil, fmt.Errorf("%s: an entry has no name or no value", key)
		}
	}
	return out, nil
}

// SHA256Text accepts a digest in either case, with or without "sha256:".
func SHA256Text(text string) (string, bool) {
	text = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(text)), "sha256:")
	raw, err := hex.DecodeString(text)
	return text, err == nil && len(raw) == 32
}
