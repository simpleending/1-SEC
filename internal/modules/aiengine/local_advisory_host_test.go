package aiengine

import (
	"context"
	"strings"
	"testing"
)

func localHostFixtureSettings(runtime, model string, confirmed bool) map[string]any {
	block := map[string]any{"endpoint": "http://[::1]:18181", "model": model}
	if confirmed {
		block["confirm_isolated_runtime"] = true
	}
	return map[string]any{runtime: block, "gemini_api_key": "fictional-unused-key"}
}

func localHostRemoteFixture(t *testing.T) (*directRouteFixture, OpenRouterPilotScope) {
	t.Helper()
	f := directRouteHarness(t)
	installation := OpenRouterPilotScope{
		TenantID: strings.Repeat("a", 64), InstanceID: strings.Repeat("b", 64),
		PolicyRevision: strings.Repeat("c", 64), Plan: f.current.Plan,
	}
	f.approval.Pin.Scope.Operator.TenantID = installation.TenantID
	f.approval.Pin.Scope.Operator.InstanceID = installation.InstanceID
	f.current = f.approval.Pin.Scope
	if !installation.valid() {
		t.Fatal("invalid fixture scope could mask a selector regression")
	}
	return f, installation
}

func TestLocalAdvisoryCapabilityFromSettingsOnly(t *testing.T) {
	for _, tc := range []struct {
		runtime, model          string
		confirmed, experimental bool
		requestsSchema          bool
	}{
		{"llama_cpp", "fixture-alias", false, false, true},
		{"ollama", "fixture:1b", true, false, true},
		{"lm_studio", "fixture-alias", true, false, true},
		{"mlx_lm", "default_model", true, true, false},
	} {
		t.Run(tc.runtime, func(t *testing.T) {
			settings := localHostFixtureSettings(tc.runtime, tc.model, tc.confirmed)
			resolved, capability, err := inspectLocalAdvisory(settings)
			want := localAdvisoryCapability{localAdvisoryConfiguredUnprobed, tc.runtime, tc.experimental, tc.requestsSchema}
			if err != nil || capability != want || resolved.model != tc.model ||
				resolved.addr.String() != "[::1]:18181" {
				t.Fatalf("expected only the documented local runtime capability: %+v", capability)
			}
			if selected, err := ValidateLocalAdvisorySettings(settings); !selected || err != nil {
				t.Fatal("the existing settings-only check disagrees with profile selection")
			}
		})
	}
	if _, capability, err := inspectLocalAdvisory(map[string]any{"gemini_api_key": "fictional-unused-key"}); err != nil ||
		capability != (localAdvisoryCapability{state: localAdvisoryUnselected}) {
		t.Fatal("legacy config acquired a local runtime capability")
	}
}

func TestPrivateProviderRoutesRejectLocalSelectionWithoutDispatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings map[string]any
		want     localAdvisoryState
	}{
		{"llama", localHostFixtureSettings("llama_cpp", "fixture-alias", false), localAdvisoryConfiguredUnprobed},
		{"ollama", localHostFixtureSettings("ollama", "fixture:1b", true), localAdvisoryConfiguredUnprobed},
		{"studio", localHostFixtureSettings("lm_studio", "fixture-alias", true), localAdvisoryConfiguredUnprobed},
		{"experimental", localHostFixtureSettings("mlx_lm", "default_model", true), localAdvisoryConfiguredUnprobed},
		{"bad host", exampleLocalSettings("http://localhost:18181"), localAdvisoryInvalid},
		{"case variant", localHostFixtureSettings("Ollama", "fixture:1b", true), localAdvisoryInvalid},
		{"missing confirmation", localHostFixtureSettings("ollama", "fixture:1b", false), localAdvisoryInvalid},
		{"ambiguous", map[string]any{"llama_cpp": nil, "mlx_lm": nil}, localAdvisoryInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, installation := localHostRemoteFixture(t)
			scope := f.current.Operator
			_, local, err := inspectLocalAdvisory(tc.settings)
			if local.state != tc.want || (err != nil) != (tc.want == localAdvisoryInvalid) {
				t.Fatal("invalid or ambiguous local intent was not preserved")
			}
			if local.state == localAdvisoryInvalid && (local.runtime != "" || local.experimental || local.requestsSchema) {
				t.Fatal("invalid settings acquired a valid runtime label")
			}
			host := newPrivateProviderRoutes(true, local, installation, nil, nil, f.newRoute())
			payload, sig := f.sign(f.approval)
			got := host.runDirect(context.Background(), "openai", "triage", scope, payload, sig)
			routed := host.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, "", "")
			if host != nil || got.Reason != "route_unavailable" || routed.Reason != "route_unavailable" ||
				got.AttemptStarted || routed.AttemptStarted || len(f.events) != 0 {
				t.Fatal("local intent fell through to a manual egress host")
			}
		})
	}

	f, installation := localHostRemoteFixture(t)
	scope := f.current.Operator
	_, missing, _ := inspectLocalAdvisory(nil)
	_, local, _ := inspectLocalAdvisory(map[string]any{})
	if missing != (localAdvisoryCapability{}) || missing.selected() ||
		newPrivateProviderRoutes(true, missing, installation, nil, nil, f.newRoute()) != nil ||
		newPrivateProviderRoutes(false, local, installation, nil, nil, f.newRoute()) != nil || len(f.events) != 0 {
		t.Fatal("missing settings inspection or remote opt-in silently allowed a provider")
	}
	host := newPrivateProviderRoutes(true, local, installation, nil, nil, f.newRoute())
	payload, sig := f.sign(f.approval)
	got := host.runDirect(context.Background(), "openai", "triage", scope, payload, sig)
	if host == nil || !got.AttemptStarted || got.Disposition != "verified_synthetic_reply" ||
		strings.Join(f.events, ",") != "fence,reservation,read,fence,send" {
		t.Fatalf("an explicit non-local route no longer reaches its separately authorized fake sender: %+v", got)
	}
}
