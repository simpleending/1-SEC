package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/core"
)

func TestOptionalFilesAreCheckedBeforeStart(t *testing.T) {
	cfg := core.DefaultConfig()
	if issues := optionalFileIssues(cfg); len(issues) != 0 {
		t.Fatal(issues)
	}
	dir := t.TempDir()
	missing, damaged := filepath.Join(dir, "missing.json"), filepath.Join(dir, "damaged.json")
	if err := os.WriteFile(damaged, []byte(`{"paths":`), 0o600); err != nil {
		t.Fatal(err)
	}
	set := func(module, key string, value any) {
		m := cfg.Modules[module]
		m.Enabled, m.Settings = true, map[string]any{key: value}
		cfg.Modules[module] = m
	}
	set("api_fortress", "openapi_spec", damaged)
	set("ai_containment", "role_policy_file", missing)
	set("quantum_crypto", "cbom", map[string]any{"file": missing})
	issues := strings.Join(optionalFileIssues(cfg), "\n")
	for _, name := range []string{"api_fortress", "ai_containment", "quantum_crypto"} {
		if !strings.Contains(issues, name) {
			t.Errorf("%s: its file is not checked:\n%s", name, issues)
		}
	}
	names := []string{}
	for _, m := range builtin.New() {
		names = append(names, m.Name())
	}
	for _, name := range readOnlyStart {
		if !slices.Contains(names, name) {
			t.Errorf("%q is not a module", name)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Error("the check wrote files")
	}
}

func TestWebDoorRulesAreCheckedWithoutAStart(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.WebDoor = core.WebDoorConfig{Enabled: true, Block: []core.WebDoorBlock{{Path: "/*", Rules: []string{"sqli", "known_auth_bypass"}}}}
	if issues := optionalFileIssues(cfg); len(issues) != 0 {
		t.Errorf("good names refused: %v", issues)
	}
	cfg.WebDoor.Block[0].Rules = []string{"sql"}
	if issues := optionalFileIssues(cfg); len(issues) != 1 || !strings.Contains(issues[0], `"sql"`) {
		t.Errorf("wrong name accepted: %v", issues)
	}
}
