package main

import (
	"strings"
	"testing"
)

func TestConsoleModelSetupReviewIsInert(t *testing.T) {
	s := testConsole(t)
	consoleType(s, "/ai setup\r")
	for _, text := range []string{"Rules do not need AI", "Triage", "Deep analysis", "named, enrolled", "No automatic fallback",
		"do not enter keys", "no write, probe or provider connection"} {
		if !strings.Contains(s.doc, text) {
			t.Errorf("setup review lacks %q", text)
		}
	}
	ref := s.doc
	if s.key("enter") || s.doc != ref || s.tab != commandsTab || s.theme != "mono" {
		t.Fatal("Enter did not stay in the read-only reference")
	}
	if !strings.Contains(s.frame(32, 10), "OFFLINE") {
		t.Fatal("setup reference lost the compact offline marker")
	}
	consoleType(s, "/setup")
	if rows := s.matches(); len(rows) == 0 || rows[0].name != "setup" {
		t.Fatal("AI review displaced the setup command help")
	}
}

func TestConsoleModelSetupReviewCoversExactProviderAndRuntimePaths(t *testing.T) {
	s := testConsole(t)
	consoleType(s, "/providers\r")
	for _, item := range []struct {
		query, exact, evidence string
	}{
		{"openrouter", "openrouter", "distinct scoped OpenRouter approvals"},
		{"deepseek", "deepseek", "rolling alias is not a verified model"},
		{"gemini", "gemini", "Legacy Gemini configuration is separate"},
		{"anthropic", "anthropic", "direct Anthropic account, not an OpenRouter key"},
		{"openai", "openai", "API account, not a ChatGPT or Codex sign-in"},
		{"llama_cpp", "llama-cpp", "reviewed, preloaded local weights"},
		{"ollama", "ollama", "exact installed model tag; no latest or cloud alias"},
		{"lm_studio", "lm-studio", "preloaded local model with auto-loading and downloads off"},
		{"mlx_lm", "mlx-lm", "Experimental; Apple Silicon candidate"},
	} {
		s.key("clear")
		consoleType(s, item.query)
		rows := s.matches()
		if len(rows) != 1 || rows[0].name != item.exact {
			t.Fatalf("the exact %s review is missing", item.exact)
		}
		s.key("enter")
		if !strings.Contains(s.doc, "SETUP REVIEW") || !strings.Contains(s.doc, item.evidence) ||
			!strings.Contains(s.doc, "cannot run an action") {
			t.Fatalf("wrong or active %s setup review", item.exact)
		}
	}
}
