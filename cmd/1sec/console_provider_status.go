package main

import (
	"fmt"
	"time"
)

type consoleProviderRef string

const (
	consoleLlamaCPP consoleProviderRef = "llama_cpp"
	consoleOllama   consoleProviderRef = "ollama"
	consoleLMStudio consoleProviderRef = "lm_studio"
	consoleMLXLM    consoleProviderRef = "mlx_lm"
)

// Presentation-only seam. The normal CLI supplies nil; no approved host feeds
// this view. A future trusted caller must authorize and project the snapshot
// before entry for one exact purpose. The console copies the rendered
// pages and does not calculate their age or retain this snapshot.
type consoleProviderSnapshot struct {
	purpose consoleProviderPurpose
	rows    map[consoleProviderRef]consoleProviderStatus
	// Admission is populated by a trusted host for the exact purpose.
	admitted map[consoleProviderRef]struct{}
}

type consoleProviderPurpose uint8

const (
	consolePurposeUnreported consoleProviderPurpose = iota
	consolePurposeTriage
	consolePurposeDeepAnalysis
	consolePurposeAdvisory
)

func (p consoleProviderPurpose) label() string {
	switch p {
	case consolePurposeTriage:
		return "Triage"
	case consolePurposeDeepAnalysis:
		return "Deep analysis"
	case consolePurposeAdvisory:
		return "Advisory"
	default:
		return ""
	}
}

type consoleProviderStatus struct {
	state     consoleProviderReportedState
	evidence  consoleProviderEvidence
	freshness consoleProviderFreshness
	model     consoleReportedModel
	usage     consoleProviderUsage
}

type consoleProviderReportedState uint8

const (
	consoleStatusUnreported consoleProviderReportedState = iota
	consoleStatusUnconfigured
	consoleStatusConfiguredUntested
	consoleStatusConnected
	consoleStatusUnavailable
	consoleStatusInvalidCredentials
	consoleStatusExhaustedBudget
)

type consoleProviderEvidence uint8

const (
	consoleEvidenceUnreported consoleProviderEvidence = iota
	consoleEvidenceConfiguration
	consoleEvidenceProbe
	consoleEvidenceInference
	consoleEvidenceGuard
)

type consoleProviderFreshness uint8

const (
	consoleFreshnessUnreported consoleProviderFreshness = iota
	consoleFreshAtCapture
	consoleStaleAtCapture
)

type consoleReportedModel uint8

const (
	consoleModelUnreported consoleReportedModel = iota
	consoleModelRoutedDeepSeek
	consoleModelRoutedNemotron
	consoleModelGeminiHydrogen
	consoleModelClaudeHaiku
	consoleModelOpenAILuna
)

// Only a pinned, matching-family inference receipt can present one of these
// labels. A rolling alias, local alias or endpoint probe is not identity proof.
var consoleReportedModels = [...]struct {
	provider consoleProviderRef
	purpose  consoleProviderPurpose
	label    string
}{
	consoleModelRoutedDeepSeek: {provider: consoleProviderRef(providerOpenRouter), purpose: consolePurposeDeepAnalysis, label: "deepseek/deepseek-v4.1-flash-1214"},
	consoleModelRoutedNemotron: {provider: consoleProviderRef(providerOpenRouter), purpose: consolePurposeTriage, label: "nvidia/nemotron-3.5-lightning-20260807"},
	consoleModelGeminiHydrogen: {provider: consoleProviderRef(providerGemini), label: "gemini-4-hydrogen"},
	consoleModelClaudeHaiku:    {provider: consoleProviderRef(providerAnthropic), label: "claude-haiku-5-5"},
	consoleModelOpenAILuna:     {provider: consoleProviderRef(providerOpenAI), label: "gpt-6-luna"},
}

func (v consoleProviderStatus) effectiveModel(ref consoleProviderRef, purpose consoleProviderPurpose) string {
	if v.state != consoleStatusConnected || v.evidence != consoleEvidenceInference ||
		v.freshness != consoleFreshAtCapture || int(v.model) >= len(consoleReportedModels) {
		return ""
	}
	model := consoleReportedModels[v.model]
	if model.provider != ref || (model.purpose != consolePurposeUnreported && model.purpose != purpose) {
		return ""
	}
	return model.label
}

const consoleNoProviderReport = "Not reported"

func (v consoleProviderStatus) statusLabel(ref consoleProviderRef) string {
	evidence := v.evidence
	switch v.state {
	case consoleStatusUnconfigured:
		if evidence == consoleEvidenceConfiguration {
			return "Not configured"
		}
	case consoleStatusConfiguredUntested:
		if evidence == consoleEvidenceConfiguration {
			return "Configured, not tested"
		}
		if v.freshness == consoleStaleAtCapture &&
			(evidence == consoleEvidenceProbe || evidence == consoleEvidenceInference || evidence == consoleEvidenceGuard) {
			return "Configured; prior evidence stale"
		}
	case consoleStatusConnected:
		switch evidence {
		case consoleEvidenceProbe:
			return "Endpoint replied at check"
		case consoleEvidenceInference:
			if ref == consoleProviderRef(providerDeepSeek) || ref == consoleMLXLM {
				return "Reply reported; model unverified"
			}
			return "Inference receipt reported"
		}
	case consoleStatusUnavailable:
		switch evidence {
		case consoleEvidenceConfiguration:
			return "Settings unavailable"
		case consoleEvidenceProbe, consoleEvidenceInference, consoleEvidenceGuard:
			return "Unavailable in snapshot"
		}
	case consoleStatusInvalidCredentials:
		if _, hosted := findCredentialProvider(providerID(ref)); hosted &&
			(evidence == consoleEvidenceProbe || evidence == consoleEvidenceInference) {
			return "Invalid credentials reported"
		}
	case consoleStatusExhaustedBudget:
		if _, hosted := findCredentialProvider(providerID(ref)); hosted && evidence == consoleEvidenceGuard {
			return "Budget exhausted at capture"
		}
	}
	return consoleNoProviderReport
}

func (v consoleProviderStatus) readout(ref consoleProviderRef, purpose consoleProviderPurpose) (hint, body, model string) {
	state := v.statusLabel(ref)
	hint = state
	freshness, evidence := "not reported", "not reported"
	if state != consoleNoProviderReport {
		switch v.freshness {
		case consoleFreshAtCapture:
			freshness = "Fresh when collected"
		case consoleStaleAtCapture:
			freshness = "Stale when collected; historical only"
			hint = "Stale snapshot"
		}
		switch v.evidence {
		case consoleEvidenceConfiguration:
			evidence = "Configuration only"
		case consoleEvidenceProbe:
			evidence = "Authorized endpoint check"
		case consoleEvidenceInference:
			evidence = "Authorized inference receipt"
		case consoleEvidenceGuard:
			evidence = "Local admission check"
		}
	}
	model = v.effectiveModel(ref, purpose)
	modelLabel := model
	if modelLabel == "" {
		modelLabel = "not verified"
	}
	return hint, fmt.Sprintf("Status: %s\nFreshness: %s\nEvidence: %s\nEffective model: %s\n%s",
		state, freshness, evidence, modelLabel, v.usage.readout()), model
}

type consoleProviderUsageState uint8

const (
	consoleUsageUnreported consoleProviderUsageState = iota
	consoleUsageNotApplicable
	consoleUsageMeasured
)

type consoleProviderUsage struct {
	kind                                consoleProviderUsageState
	startMinuteUTC, endMinuteUTC        uint32 // actual engine-meter interval; not an inferred period
	requests, inputTokens, outputTokens consoleMeasuredCount
}

type consoleMeasuredCount struct {
	value uint64
	known bool
}

func (n consoleMeasuredCount) measured() bool { return n.known && n.value <= (1<<53)-1 }

func (n consoleMeasuredCount) label() string {
	if !n.measured() {
		return "not reported"
	}
	return fmt.Sprint(n.value)
}

func (u consoleProviderUsage) readout() string {
	switch {
	case u.kind == consoleUsageNotApplicable:
		return "Usage: not applicable"
	case u.kind != consoleUsageMeasured || u.startMinuteUTC == 0 || u.endMinuteUTC <= u.startMinuteUTC ||
		u.endMinuteUTC-u.startMinuteUTC > 31*24*60 ||
		(!u.requests.measured() && !u.inputTokens.measured() && !u.outputTokens.measured()):
		return "Usage: not reported"
	}
	formatMinute := func(minute uint32) string {
		return time.Unix(int64(minute)*60, 0).UTC().Format("2006-01-02 15:04Z")
	}
	return fmt.Sprintf("Usage at capture: engine meter (end exclusive)\n%s to %s\nCompleted requests: %s\nInput tokens: %s\nOutput tokens: %s",
		formatMinute(u.startMinuteUTC), formatMinute(u.endMinuteUTC),
		u.requests.label(), u.inputTokens.label(), u.outputTokens.label())
}
