package aiengine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Protocol aliases, not an inventory of installed models. These matrix
// tests construct no HTTP listener, socket, engine process, key or model.
var localSmokeProfiles = [...]struct {
	name, model            string
	confirm, schema, cache bool
	reasoning              string
}{
	{"llama_cpp", "fixture-local-alias", false, true, true, "none"},
	{"ollama", "fixture-small:reviewed", true, true, false, "none"},
	{"lm_studio", "fixture-local-alias", true, true, false, ""},
	{"mlx_lm", "default_model", true, false, false, ""},
}

func TestLocalProfilesSmokeMatrixUsesOnlyInertTransport(t *testing.T) {
	const system = "Return one JSON object {\"review_focus\":\"...\"} with a value of check_identity_scope, check_source_coverage, check_change_context, or insufficient_evidence. Focus on verification only. Do not infer a confirmed incident or direct an action."
	schema, exists := core.EventSchemaMap()["auth_failure"]
	severity := core.SeverityLow.String()
	if !exists || schema.Type != "auth_failure" || schema.Category != "auth" || severity != "LOW" {
		t.Fatal("registered event envelope changed; review this fixture explicitly")
	}
	fact := localAdvisoryFact{Type: schema.Type, Category: schema.Category, Severity: severity}
	data, err := json.Marshal(fact)
	if err != nil || string(data) != "{\"type\":\"auth_failure\",\"category\":\"auth\",\"severity\":\"LOW\"}" {
		t.Fatal("fixture is not the exact registered structural event")
	}
	for _, profile := range localSmokeProfiles {
		t.Run(profile.name, func(t *testing.T) {
			fields := map[string]any{"endpoint": "http://127.0.0.1:18181", "model": profile.model}
			if profile.confirm {
				fields["confirm_isolated_runtime"] = "true" // Not the boolean opt-in.
				settings := map[string]any{profile.name: fields}
				if _, capability, err := inspectLocalAdvisory(settings); err == nil ||
					capability.state != localAdvisoryInvalid || !capability.selected() {
					t.Fatal("bad local confirmation must keep cloud unavailable")
				}
				fields["confirm_isolated_runtime"] = true
			}
			cfg, capability, err := inspectLocalAdvisory(map[string]any{profile.name: fields})
			if err != nil || capability.state != localAdvisoryConfiguredUnprobed ||
				capability.runtime != profile.name || capability.requestsSchema != profile.schema ||
				capability.experimental != (profile.name == "mlx_lm") {
				t.Fatal("settings acceptance must not report runtime or model health")
			}
			good := strings.Replace(exampleLocalReply, "fixture-alias", profile.model, 1)
			for _, tc := range []struct {
				name, body, focus, reason string
				status                    int
			}{
				{"valid_response", good, "check_identity_scope", "", http.StatusOK},
				{"wrong_alias", strings.Replace(good, profile.model, "different_fixture_model", 1), "", "reply_rejected", http.StatusOK},
				{"refusal", strings.Replace(good, "\"role\":\"assistant\"", "\"role\":\"assistant\",\"refusal\":\"fixture-refusal\"", 1), "", "reply_rejected", http.StatusOK},
				{"redirect", "", "", "request_failed", http.StatusTemporaryRedirect},
				{"offline", "", "", "request_failed", 0},
				{"oversized", good + strings.Repeat(" ", localAdvisoryMaxReply), "", "reply_rejected", http.StatusOK},
			} {
				t.Run(tc.name, func(t *testing.T) {
					advisory := newLocalAdvisory(cfg)
					native, ok := advisory.client.Transport.(*http.Transport)
					if !ok || native.Proxy != nil || native.DialContext == nil || !native.DisableKeepAlives ||
						!native.DisableCompression || native.MaxConnsPerHost != 1 ||
						native.MaxResponseHeaderBytes != localAdvisoryMaxReply ||
						advisory.client.Timeout != localAdvisoryTimeout {
						t.Fatal("unexpected native transport safety envelope")
					}
					calls := 0
					// Replace the native transport before any call; even
					// the redirect below can't open a socket.
					advisory.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
						calls++
						if calls != 1 || req.Method != http.MethodPost ||
							req.URL.String() != "http://127.0.0.1:18181/v1/chat/completions" ||
							req.GetBody != nil || req.Header.Get("Authorization") != "" ||
							req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("Cookie") != "" {
							t.Fatal("advisory retried, changed the exact route or carried authority")
						}
						body, err := io.ReadAll(req.Body)
						req.Body.Close()
						var wire map[string]json.RawMessage
						if err != nil || len(body) > 2048 || json.Unmarshal(body, &wire) != nil ||
							localJSONString(wire["model"]) != profile.model ||
							string(wire["stream"]) != "false" || string(wire["max_tokens"]) != "64" ||
							(wire["response_format"] != nil) != profile.schema ||
							(wire["cache_prompt"] != nil) != profile.cache ||
							(profile.cache && string(wire["cache_prompt"]) != "false") ||
							(wire["reasoning_effort"] != nil) != (profile.reasoning != "") ||
							localJSONString(wire["reasoning_effort"]) != profile.reasoning ||
							wire["tools"] != nil || wire["tool_choice"] != nil || wire["api_key"] != nil {
							t.Fatal("profile did not honor its bounded advisory-only request form")
						}
						var messages []map[string]json.RawMessage
						if json.Unmarshal(wire["messages"], &messages) != nil || len(messages) != 2 ||
							len(messages[0]) != 2 || len(messages[1]) != 2 ||
							localJSONString(messages[0]["role"]) != "system" || localJSONString(messages[0]["content"]) != system ||
							localJSONString(messages[1]["role"]) != "user" || localJSONString(messages[1]["content"]) != string(data) {
							t.Fatal("profile sent more than the fixed role prompt and the registered structural event")
						}
						if tc.status == 0 {
							return nil, errors.New("fixture error must never reach an advisory")
						}
						res := localFixtureResponse(tc.status, tc.body)
						if tc.status == http.StatusTemporaryRedirect {
							res.Header.Set("Location", "http://fixture-invalid.invalid/never")
						}
						return res, nil
					})
					cancelled, cancel := context.WithCancel(context.Background())
					cancel()
					if f, r := advisory.review(cancelled, fact); f != "" || r != "request_skipped" || calls != 0 {
						t.Fatal("cancelled input reached transport or advice")
					}
					got, reason := advisory.review(context.Background(), fact)
					if got != tc.focus || reason != tc.reason || calls != 1 {
						t.Fatal("outcome was not exactly the expected advisory or fixed failure")
					}
				})
			}
		})
	}
}

func TestLocalProviderStatusCannotReportHostedCredentialsOrBudget(t *testing.T) {
	for _, profile := range localSmokeProfiles {
		t.Run(profile.name, func(t *testing.T) {
			h := providerStatusFixture(t)
			r := fixtureStatusRoute(profile.name, 2)
			if !h.configure(statusTriage, statusConfig{r, statusReady, profile.model}) {
				t.Fatal("could not bind local status fixture")
			}
			untested := func() {
				row := h.snapshot(t).Rows[statusTriage]
				if row.Status != "configured_untested" || row.CredentialMode != "local_no_key" ||
					statusText(row.Provider) != profile.name || row.ConfiguredModel != nil ||
					row.EffectiveModel != nil || row.Usage.Kind != "unknown" ||
					row.Evidence.LastObservedAt != nil {
					t.Fatal("local setup was overstated as health, usage, identity or hosted authority")
				}
			}
			untested()
			for _, code := range []statusCode{"spend_limit_reached", "provider_quota_exhausted"} {
				a := h.status.begin(statusTriage, r, statusAdmissionOrigin)
				if a.owner == nil || h.status.recordAdmission(a, statusResult{code: code, until: h.now.Add(time.Minute)}) {
					t.Fatal("a local runtime acquired a hosted quota/budget state")
				}
				untested()
			}
			attempt := h.status.begin(statusTriage, r, statusInferenceOrigin)
			if h.status.recordInference(attempt, statusResult{code: "credential_rejected"}) {
				t.Fatal("a local runtime acquired a hosted key state")
			}
			untested()
			if !h.status.recordInference(attempt, statusResult{code: "unreachable"}) {
				t.Fatal("unknown hosted state displaced the valid no-key failure path")
			}
			view := h.snapshot(t)
			if row := view.Rows[statusTriage]; row.Status != "unavailable" || statusText(row.Reason) != "unreachable" ||
				row.EffectiveModel != nil || view.Rows[statusDeepAnalysis].Status != "unconfigured" {
				t.Fatal("local failure or unrelated purpose was misreported")
			}
			attempt = h.status.begin(statusTriage, r, statusInferenceOrigin)
			if !h.status.recordInference(attempt, statusResult{code: statusSuccess, modelProof: profile.model}) {
				t.Fatal("exact fixture inference observation not recognized")
			}
			row := h.snapshot(t).Rows[statusTriage]
			if row.Status != "connected" || row.ConfiguredModel != nil || row.EffectiveModel != nil || row.Usage.Kind != "unknown" ||
				row.Evidence.LastSuccessfulInferenceAt == nil || row.Evidence.LastSuccessfulProbeAt != nil {
				t.Fatal("a local label, advisory receipt or absent meter became identity, probe or usage")
			}
		})
	}
}
