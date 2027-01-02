package core

import (
	"fmt"
	"maps"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const RedactedValue = "[REDACTED]"

// WithoutDatasetReferences is a read-only display projection. Other settings,
// including the caller's choice of secret display, keep their prior behavior.
// Storage, validation and runtime consumers must use the original config.
func (c *Config) WithoutDatasetReferences() *Config {
	if c == nil {
		return nil
	}
	m := c.Modules["data_poisoning"]
	_, hasPlan := m.Settings["dataset_revision_plans"]
	if _, present := m.Settings["dataset_expectations"]; !present && !hasPlan {
		return c
	}
	out := *c
	out.Modules = maps.Clone(c.Modules)
	m.Settings = maps.Clone(m.Settings)
	delete(m.Settings, "dataset_expectations")
	delete(m.Settings, "dataset_revision_plans")
	out.Modules["data_poisoning"] = m
	return &out
}

// RedactSecrets returns a copy of v with sensitive fields replaced by a marker.
func RedactSecrets(v interface{}) interface{} {
	switch c := v.(type) {
	case *Config:
		v = c.WithoutDatasetReferences()
	case Config:
		v = (&c).WithoutDatasetReferences()
	}
	normalized, err := normalizeForRedaction(v)
	if err != nil {
		return RedactedValue
	}
	return redactSecretFields("", normalized)
}

// RedactConfig returns a JSON/YAML friendly, redacted config shape.
func RedactConfig(cfg *Config) map[string]interface{} {
	redacted, ok := RedactSecrets(cfg).(map[string]interface{})
	if !ok {
		return map[string]interface{}{"error": "failed to redact config"}
	}
	// Asset identities, enrollment mappings and private feed/state locations are
	// never part of the general configuration endpoint, including open-read mode.
	delete(redacted, "exposure")
	return redacted
}

// RedactLogEntries replaces configured secret values in log entries.
func RedactLogEntries(entries []LogEntry, cfg *Config) []LogEntry {
	secrets := ConfiguredSecretValues(cfg)
	if len(secrets) == 0 {
		return entries
	}

	out := make([]LogEntry, len(entries))
	for i, entry := range entries {
		entry.Raw = RedactString(entry.Raw, secrets)
		entry.Message = RedactString(entry.Message, secrets)
		out[i] = entry
	}
	return out
}

// ConfiguredSecretValues extracts concrete secret strings from config fields.
func ConfiguredSecretValues(cfg *Config) []string {
	normalized, err := normalizeForRedaction(cfg)
	if err != nil {
		return nil
	}
	secrets := make(map[string]struct{})
	collectSecretValues("", normalized, secrets)

	out := make([]string, 0, len(secrets))
	for s := range secrets {
		if len(s) >= 4 {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return len(out[i]) > len(out[j])
	})
	return out
}

// RedactString replaces exact configured secret values in s.
func RedactString(s string, secrets []string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, secret, RedactedValue)
	}
	return s
}

func normalizeForRedaction(v interface{}) (interface{}, error) {
	data, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var normalized interface{}
	if err := yaml.Unmarshal(data, &normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

func redactSecretFields(key string, v interface{}) interface{} {
	if isSensitiveKey(key) {
		return redactedSecretValue(v)
	}

	switch typed := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			if webhookParam(key, k) {
				out[k] = redactedSecretValue(val)
				continue
			}
			out[k] = redactSecretFields(k, val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(typed))
		for i, val := range typed {
			out[i] = redactSecretFields(key, val)
		}
		return out
	default:
		return v
	}
}

func redactedSecretValue(v interface{}) interface{} {
	switch typed := v.(type) {
	case nil:
		return nil
	case string:
		if typed == "" {
			return ""
		}
		return RedactedValue
	case []interface{}:
		if len(typed) == 0 {
			return typed
		}
		return RedactedValue
	case map[string]interface{}:
		if len(typed) == 0 {
			return typed
		}
		return RedactedValue
	default:
		if fmt.Sprint(typed) == "" {
			return typed
		}
		return RedactedValue
	}
}

func collectSecretValues(key string, v interface{}, secrets map[string]struct{}) {
	if isSensitiveKey(key) {
		collectStrings(v, secrets)
		return
	}

	switch typed := v.(type) {
	case map[string]interface{}:
		for k, val := range typed {
			if webhookParam(key, k) {
				collectStrings(val, secrets)
				continue
			}
			collectSecretValues(k, val, secrets)
		}
	case []interface{}:
		for _, val := range typed {
			collectSecretValues(key, val, secrets)
		}
	}
}

func collectStrings(v interface{}, out map[string]struct{}) {
	switch typed := v.(type) {
	case string:
		if strings.TrimSpace(typed) != "" {
			out[typed] = struct{}{}
		}
	case []interface{}:
		for _, val := range typed {
			collectStrings(val, out)
		}
	case map[string]interface{}:
		for _, val := range typed {
			collectStrings(val, out)
		}
	}
}

// webhookParam is the address of a response rule. Chat services put the secret
// in the address itself.
func webhookParam(parent, key string) bool {
	return normalizeSecretKey(parent) == "params" && normalizeSecretKey(key) == "url"
}

func isSensitiveKey(key string) bool {
	n := normalizeSecretKey(key)
	if n == "" {
		return false
	}

	exact := map[string]bool{
		"token":         true,
		"tokens":        true,
		"password":      true,
		"authorization": true,
		"externalid":    true, // of a role in another AWS account
		"aliveurl":      true, // monitors put the secret in the address
	}
	if exact[n] {
		return true
	}

	contains := []string{
		"apikey",
		"apikeys",
		"readonlykey",
		"readonlykeys",
		"secret",
		"clientsecret",
		"authtoken",
		"bearertoken",
		"geminiapikey",
		"webhook",
	}
	for _, marker := range contains {
		if strings.Contains(n, marker) {
			return true
		}
	}

	return strings.HasSuffix(n, "token") || strings.HasSuffix(n, "tokens")
}

var redactKeyTable = strings.NewReplacer("_", "", "-", "", ".", "", " ", "")

func normalizeSecretKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	replacer := redactKeyTable
	return replacer.Replace(key)
}
