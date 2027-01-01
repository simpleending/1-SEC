package core

import (
	"strings"
	"testing"
)

func TestIsolateSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enforcement = &EnforcementConfig{Isolate: &IsolateConfig{Management: []string{"198.51.100.0/24", "10.0.0.0/8", "jump.example.com"}}}
	_, errs := cfg.Validate()
	text := strings.Join(errs, "\n")
	if !strings.Contains(text, "10.0.0.0/8 is too wide") || !strings.Contains(text, "jump.example.com") {
		t.Errorf("the check of the settings says %q", text)
	}
	if kept, err := (*IsolateConfig)(nil).Kept(); kept != nil || err != nil {
		t.Error(kept, err)
	}
	if _, err := (&IsolateConfig{Management: make([]string, maxIsolateManagement+1)}).Kept(); err == nil {
		t.Error("a list without end")
	}
	// The same addresses are safe from the block of a range.
	if got := cfg.keptReachable(); len(got) != 3 {
		t.Error(got)
	}
}
