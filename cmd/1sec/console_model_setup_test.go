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
	openrouter := consoleProviderRef(providerOpenRouter)
	blocked := consoleProviderRef(providerDeepSeek)
	s, err := newConsoleWithProviderSnapshot(nil, true, &consoleProviderSnapshot{
		purpose:  consolePurposeAdvisory,
		admitted: map[consoleProviderRef]struct{}{openrouter: {}, blocked: {}, consoleMLXLM: {}},
		rows: map[consoleProviderRef]consoleProviderStatus{
			openrouter: {state: consoleStatusInvalidCredentials, evidence: consoleEvidenceProbe, freshness: consoleFreshAtCapture},
			blocked:    {state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := s.tabs[providersTab]
	if len(rows) != 1 || rows[0].name != "openrouter" || !strings.Contains(rows[0].hint, "Invalid credentials") {
		t.Fatal("only an admitted, implemented provider may be visible, even when it fails")
	}
	consoleType(s, "/openrouter\r")
	for _, word := range []string{"Scope: Advisory only.", "Invalid credentials", "approved service", "cannot run an action"} {
		if !strings.Contains(s.doc, word) {
			t.Fatalf("missing bounded provider status: %s", word)
		}
	}
	for _, word := range []string{"Connected", "In development", "DeepSeek (direct)", "MLX-LM"} {
		if strings.Contains(s.doc, word) {
			t.Fatalf("exposed unverified capability: %s", word)
		}
	}
}
