package main

import (
	"strings"
	"testing"
)

func TestConsoleProviderSnapshotNavigation(t *testing.T) {
	openAI := consoleProviderRef(providerOpenAI)
	snapshot := &consoleProviderSnapshot{purpose: consolePurposeTriage, rows: map[consoleProviderRef]consoleProviderStatus{
		openAI:                               {state: consoleStatusConfiguredUntested, evidence: consoleEvidenceConfiguration, freshness: consoleFreshAtCapture},
		consoleLlamaCPP:                      {state: consoleStatusUnconfigured, evidence: consoleEvidenceConfiguration},
		consoleProviderRef("not-a-provider"): {state: consoleStatusConnected, evidence: consoleEvidenceInference},
	}}
	s, err := newConsoleWithProviderSnapshot(nil, true, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	delete(snapshot.rows, openAI)
	if len(s.tabs[providersTab]) != 9 {
		t.Fatal("snapshot cannot add providers")
	}
	consoleType(s, "/providers\ropena")
	rows := s.matches()
	if len(rows) != 1 || rows[0].name != "openai" || rows[0].hint != "Configured, not tested" {
		t.Fatalf("wrong read-only result: %+v", rows)
	}
	if !strings.Contains(s.frame(60, 14), "Snapshot: Triage") {
		t.Fatal("provider list should label the snapshot purpose")
	}
	consoleType(s, "i\r")
	want := []string{"OpenAI", "Status: Configured, not tested", "Freshness: Fresh when collected",
		"Evidence: Configuration only", "Effective model: not verified", "Usage: not reported", "Scope: Triage only.", "sends nothing"}
	for _, phrase := range want {
		if !strings.Contains(s.doc, phrase) {
			t.Errorf("read-only details missing %q", phrase)
		}
	}
	page := s.doc
	if s.key("enter") || s.doc != page {
		t.Fatal("Enter in details must not check or configure")
	}
	frame := s.frame(32, 10)
	if !strings.Contains(frame, "OFFLINE") || !strings.Contains(frame, "OpenAI") || strings.Contains(frame, "\x1b[0m") {
		t.Fatal("snapshot should preserve compact OFFLINE/NO_COLOR framing")
	}
	s.key("escape")
	if s.query != "openai" || s.doc != "" {
		t.Fatal("Escape should retain the provider search")
	}
	consoleType(s, "\x15local")
	if hits := s.matches(); len(hits) != 4 || hits[0].name != "llama-cpp" || !strings.Contains(hits[3].label, "experimental") {
		t.Fatalf("wrong local runtime results: %+v", hits)
	}
	consoleType(s, "\x1b[B\r")
	if !strings.Contains(s.doc, "Ollama") || !strings.Contains(s.doc, "No trusted status supplied") {
		t.Fatal("unreported row should retain its offline reference")
	}
}

func TestConsoleProviderSnapshotRequiresMatchingEvidence(t *testing.T) {
	openAI, routed, direct, claude := consoleProviderRef(providerOpenAI), consoleProviderRef(providerOpenRouter),
		consoleProviderRef(providerDeepSeek), consoleProviderRef(providerAnthropic)
	for _, tc := range []struct {
		name         string
		ref          consoleProviderRef
		view         consoleProviderStatus
		state, model string
	}{
		{"endpoint is not inference", openAI, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceProbe, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna}, "Endpoint replied at check", ""},
		{"verified fresh inference", openAI, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna}, "Inference receipt reported", "gpt-6-luna"},
		{"stale inference", openAI, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleStaleAtCapture, model: consoleModelOpenAILuna}, "Stale snapshot", ""},
		{"engine stale shape", openAI, consoleProviderStatus{state: consoleStatusConfiguredUntested, evidence: consoleEvidenceInference, freshness: consoleStaleAtCapture, model: consoleModelOpenAILuna}, "Stale snapshot", ""},
		{"wrong model family", claude, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna}, "Inference receipt reported", ""},
		{"pinned routed model", routed, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelRoutedDeepSeek}, "Inference receipt reported", "deepseek/deepseek-v4.1-flash-1214"},
		{"direct rolling alias not proven", direct, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelRoutedDeepSeek}, "Reply reported; model unverified", ""},
		{"experimental MLX alias not proven", consoleMLXLM, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleReportedModel(255)}, "Reply reported; model unverified", ""},
		{"credentials rejected", openAI, consoleProviderStatus{state: consoleStatusInvalidCredentials, evidence: consoleEvidenceProbe, freshness: consoleFreshAtCapture}, "Invalid credentials reported", ""},
		{"budget restriction", claude, consoleProviderStatus{state: consoleStatusExhaustedBudget, evidence: consoleEvidenceGuard, freshness: consoleFreshAtCapture}, "Budget exhausted at capture", ""},
		{"untrusted readiness assertion", openAI, consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceConfiguration, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna}, "Not reported", ""},
		{"unknown enum", openAI, consoleProviderStatus{state: consoleProviderReportedState(255), evidence: consoleProviderEvidence(255), freshness: consoleProviderFreshness(255), model: consoleReportedModel(255)}, "Not reported", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hint, body, model := tc.view.readout(tc.ref, consolePurposeDeepAnalysis)
			if hint != tc.state || model != tc.model {
				t.Fatalf("hint = %q, effective model = %q", hint, model)
			}
			if tc.model != "" && !strings.Contains(body, "Effective model: "+tc.model) {
				t.Fatal("authorized effective model is missing")
			}
			if tc.model == "" && !strings.Contains(body, "Effective model: not verified") {
				t.Fatal("unverified model shown as confirmed")
			}
			if strings.Contains(body, "Status: Connected") {
				t.Fatal("historical evidence must not imply live connection")
			}
		})
	}
}

func TestConsoleProviderSnapshotUsageZeroIsNotMissing(t *testing.T) {
	const jan1 = 29453760 // Unix minute at 2026-01-01 00:00 UTC
	for _, tc := range []struct {
		name  string
		meter consoleProviderUsage
		wants []string
	}{
		{"unknown", consoleProviderUsage{requests: consoleMeasuredCount{known: true}}, []string{"Usage: not reported"}},
		{"not applicable", consoleProviderUsage{kind: consoleUsageNotApplicable}, []string{"Usage: not applicable"}},
		{"bounded window with explicit zero", consoleProviderUsage{
			kind: consoleUsageMeasured, startMinuteUTC: jan1, endMinuteUTC: jan1 + 15,
			requests: consoleMeasuredCount{known: true}, outputTokens: consoleMeasuredCount{value: 2, known: true},
		}, []string{"2026-01-01 00:00Z to 2026-01-01 00:15Z", "end exclusive", "Completed requests: 0", "Input tokens: not reported", "Output tokens: 2"}},
		{"missing window", consoleProviderUsage{kind: consoleUsageMeasured, requests: consoleMeasuredCount{known: true}}, []string{"Usage: not reported"}},
		{"reversed window", consoleProviderUsage{
			kind: consoleUsageMeasured, startMinuteUTC: jan1 + 1, endMinuteUTC: jan1,
			requests: consoleMeasuredCount{value: 11, known: true},
		}, []string{"Usage: not reported"}},
		{"over-long window", consoleProviderUsage{
			kind: consoleUsageMeasured, startMinuteUTC: jan1, endMinuteUTC: jan1 + 31*24*60 + 1,
			requests: consoleMeasuredCount{known: true},
		}, []string{"Usage: not reported"}},
		{"no valid count", consoleProviderUsage{
			kind: consoleUsageMeasured, startMinuteUTC: jan1, endMinuteUTC: jan1 + 1,
			requests: consoleMeasuredCount{value: 1 << 53, known: true},
		}, []string{"Usage: not reported"}},
		{"out of bounds count", consoleProviderUsage{
			kind: consoleUsageMeasured, startMinuteUTC: jan1, endMinuteUTC: jan1 + 1,
			requests: consoleMeasuredCount{value: 1 << 53, known: true}, inputTokens: consoleMeasuredCount{value: 5, known: true},
		}, []string{"Completed requests: not reported", "Input tokens: 5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.meter.readout()
			for _, want := range tc.wants {
				if !strings.Contains(body, want) {
					t.Errorf("usage = %q, missing %q", body, want)
				}
			}
		})
	}
}

func TestConsoleProviderSnapshotModelSearchOnlyVerified(t *testing.T) {
	s, err := newConsoleWithProviderSnapshot(nil, false, &consoleProviderSnapshot{purpose: consolePurposeDeepAnalysis, rows: map[consoleProviderRef]consoleProviderStatus{
		consoleProviderRef(providerGemini): {state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelGeminiHydrogen},
		consoleProviderRef(providerOpenAI): {state: consoleStatusConnected, evidence: consoleEvidenceProbe, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna},
	}})
	if err != nil {
		t.Fatal(err)
	}
	consoleType(s, "/providers\rhydro")
	if hits := s.matches(); len(hits) != 1 || hits[0].name != "gemini" {
		t.Fatalf("verified model should find only its source row: %+v", hits)
	}
	consoleType(s, "\r")
	if !strings.Contains(s.doc, "Scope: Deep analysis only.") {
		t.Fatal("verified result should explain its purpose scope")
	}
	s.key("escape")
	consoleType(s, "\x15gpt-6-luna\r")
	if len(s.matches()) != 0 || s.doc != "" {
		t.Fatal("unverified model must not become searchable or selectable")
	}
	offline := testConsole(t)
	consoleType(offline, "/providers\rhydro\r")
	if len(offline.matches()) != 0 || offline.doc != "" {
		t.Fatal("normal entry point must not infer verified models without a trusted snapshot")
	}
}

func TestConsoleProviderSnapshotWithoutPurposeStaysOffline(t *testing.T) {
	s, err := newConsoleWithProviderSnapshot(nil, false, &consoleProviderSnapshot{
		rows: map[consoleProviderRef]consoleProviderStatus{
			consoleProviderRef(providerOpenAI): {state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelOpenAILuna},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	consoleType(s, "/providers\ropenai\r")
	if !strings.Contains(s.doc, "No trusted status supplied") || strings.Contains(s.doc, "gpt-6-luna") {
		t.Fatal("a snapshot without an exact purpose must not render")
	}
}

func TestConsoleProviderSnapshotRoutedModelMatchesPurpose(t *testing.T) {
	v := consoleProviderStatus{state: consoleStatusConnected, evidence: consoleEvidenceInference,
		freshness: consoleFreshAtCapture, model: consoleModelRoutedNemotron}
	ref := consoleProviderRef(providerOpenRouter)
	if v.effectiveModel(ref, consolePurposeTriage) != "nvidia/nemotron-3.5-lightning-20260807" ||
		v.effectiveModel(ref, consolePurposeDeepAnalysis) != "" {
		t.Fatal("the fixed triage model must not certify the deep-analysis route")
	}
	v.model = consoleModelRoutedDeepSeek
	if v.effectiveModel(ref, consolePurposeTriage) != "" ||
		v.effectiveModel(ref, consolePurposeDeepAnalysis) != "deepseek/deepseek-v4.1-flash-1214" {
		t.Fatal("the fixed deep-analysis model must not certify the triage route")
	}
}
