package core

import (
	"strings"
	"testing"
)

func TestMovingMailIsOffUntilBothSettingsSaySo(t *testing.T) {
	with := func(move bool, kind string) *Config {
		cfg := DefaultConfig()
		cfg.Collectors.Enabled = true
		cfg.Collectors.Sources = []CollectorConfig{{Type: kind, LogPath: "imaps://a@mail.example.com/INBOX", Move: move}}
		cfg.Enforcement = &EnforcementConfig{Enabled: true, Policies: map[string]ResponsePolicyYAML{"deepfake_shield": {Enabled: true, MinSeverity: "HIGH",
			Actions: []ResponseRuleYAML{{Action: "move_mail", MinSeverity: "HIGH"}}}}}
		cfg.DefaultJournalState()
		return cfg
	}
	about := func(cfg *Config) (found []string) {
		_, errs := cfg.Validate()
		for _, e := range errs {
			if strings.Contains(e, "move") {
				found = append(found, e)
			}
		}
		return found
	}
	if got := about(with(true, "imap")); len(got) != 0 {
		t.Error(got)
	}
	if got := about(with(false, "imap")); len(got) != 1 {
		t.Errorf("move_mail without move: true: %v", got)
	}
	if got := about(with(true, "mail")); len(got) == 0 {
		t.Error("move: true was accepted for a folder of files")
	}
}
