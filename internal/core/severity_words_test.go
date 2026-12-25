package core

import (
	"slices"
	"strings"
	"testing"
)

// A mistyped severity must stop the engine: read as INFO it would let a
// response act on every alert.
func TestUnknownSeverityWordsAreErrors(t *testing.T) {
	for setting, break_ := range map[string]func(*Config){
		"policies.auth_fortress.min_severity": func(c *Config) {
			c.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {MinSeverity: "HIHG"}}
		},
		"policies.auth_fortress.actions[0].min_severity": func(c *Config) {
			c.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Actions: []ResponseRuleYAML{{Action: "block_ip", MinSeverity: "HIHG"}}}}
		},
		"auto_approve_above":                   func(c *Config) { c.Enforcement.ApprovalGate.AutoApproveAbove = "HIHG" },
		"escalation.timeouts.HIGH.escalate_to": func(c *Config) { c.Escalation.Timeouts = map[string]EscalationTimer{"HIGH": {EscalateTo: "HIHG"}} },
		"archive.sample_rules[0].max_severity": func(c *Config) { c.Archive.SampleRules = []SampleRule{{MaxSeverity: "HIHG"}} },
	} {
		cfg := DefaultConfig()
		cfg.Enforcement = &EnforcementConfig{} // not enabled: it can be turned on later
		if _, errs := cfg.Validate(); len(errs) != 0 {
			t.Fatal(errs)
		}
		break_(cfg)
		if _, errs := cfg.Validate(); !slices.ContainsFunc(errs, func(s string) bool { return strings.Contains(s, setting) && strings.Contains(s, "HIHG") }) {
			t.Errorf("%s: %v", setting, errs)
		}
	}
	for word, known := range map[string]bool{"info": true, " High ": true, "": false, "HIHG": false} {
		if KnownSeverity(word) != known {
			t.Errorf("KnownSeverity(%q) != %v", word, known)
		}
	}
}
