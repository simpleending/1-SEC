package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModuleInfoConfigDistinguishesErrorsFromAllowedDefaults(t *testing.T) {
	root := t.TempDir()
	malformed := filepath.Join(root, "private-config-marker.yaml")
	if err := os.WriteFile(malformed, []byte("private-content-marker: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{malformed, root} {
		cfg, err := loadModuleInfoConfig(path)
		if cfg != nil || err == nil {
			t.Fatal("an unreadable or invalid configuration supplied a module status")
		}
		msg := err.Error()
		if !strings.Contains(msg, "no settings or status") || strings.Contains(msg, root) || strings.Contains(msg, "private-") {
			t.Fatalf("unexpected configuration diagnostic: %q", msg)
		}
	}
	missing := filepath.Join(root, "allowed-defaults.yaml")
	if cfg, err := loadModuleInfoConfig(missing); err != nil || cfg == nil {
		t.Fatal("normal missing-file defaults were not preserved")
	}
	path := filepath.Join(root, "valid.yaml")
	if err := os.WriteFile(path, []byte("modules:\n  auth_fortress:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadModuleInfoConfig(path); err != nil || cfg == nil || cfg.IsModuleEnabled("auth_fortress") {
		t.Fatal("a valid configured-off module should stay off")
	}
}
