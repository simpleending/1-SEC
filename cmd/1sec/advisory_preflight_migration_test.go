package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

func TestLegacyGeminiMigrationPreflightDoesNotConfuseKeyWithConsent(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "synthetic-legacy-key-for-migration")
	for _, suffix := range []string{"_2", "_3", "_4"} {
		t.Setenv("GEMINI_API_KEY"+suffix, "")
	}
	check, notice, err := classifyAdvisoryPreflight(nil)
	if err != nil || check != "ai_keys" || !strings.Contains(notice, "inactive") {
		t.Fatalf("an ambient key was not reported as inactive: %s / %s / %v", check, notice, err)
	}
	_, notice, err = classifyAdvisoryPreflight(map[string]any{"legacy_gemini": true})
	if err != nil || !strings.Contains(notice, "no provider request") {
		t.Fatalf("one reviewed configured key should pass metadata-only preflight: %s / %v", notice, err)
	}
	t.Setenv("GEMINI_API_KEY_2", "synthetic-second-key-for-migration")
	if _, _, err := classifyAdvisoryPreflight(map[string]any{"legacy_gemini": true}); err == nil {
		t.Fatal("legacy key pool must produce a clear failed preflight")
	}
	check, _, err = classifyAdvisoryPreflight(map[string]any{"legacy_gemini": false, "llama_cpp": map[string]any{
		"endpoint": "http://127.0.0.1:8080", "model": "preloaded-model",
	}})
	if err != nil || check != "local_ai_settings" {
		t.Fatalf("legacy credentials must not disturb explicit local mode: %s / %v", check, err)
	}
}

func TestStoringLegacyGeminiKeyDoesNotGrantOptIn(t *testing.T) {
	for _, tc := range []struct{ name, priorFlag string }{
		{"existing-unselected", ""},
		{"existing-inactive", "      legacy_gemini: false\n"},
		{"existing-reviewed", "      legacy_gemini: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			in := "modules:\n  ai_analysis_engine:\n    enabled: true\n    settings:\n" + tc.priorFlag +
				"      gemini_api_keys: [old-fictional-one, old-fictional-two]\n      triage_workers: 2\n"
			if err := os.WriteFile(cfgPath, []byte(in), 0600); err != nil {
				t.Fatal(err)
			}
			if err := writeAIKeyToConfig(cfgPath, "synthetic-replacement-project-key"); err != nil {
				t.Fatal(err)
			}
			cfg, err := core.LoadConfig(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			settings := cfg.GetModuleSettings(aiengine.ModuleName)
			got, exists := settings["legacy_gemini"]
			if exists != (tc.priorFlag != "") || exists && got != strings.Contains(tc.priorFlag, "true") ||
				settings["gemini_api_key"] != "synthetic-replacement-project-key" ||
				settings["gemini_api_keys"] != nil || settings["triage_workers"] != 2 {
				t.Fatal("config save did not preserve prior consent and settings, or retained the superseded key pool")
			}
		})
	}
}
