package aiengine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const legacyFixtureKey = "synthetic-legacy-key-for-this-fixture"

func legacyFixtureEngine(t *testing.T, transport http.RoundTripper) *Engine {
	t.Helper()
	e := New()
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	e.ctx, e.legacyKey = ctx, legacyFixtureKey
	e.triageModel, e.deepModel = legacyGeminiTriage, legacyGeminiDeep
	e.httpClient.Transport = transport
	return e
}

func legacyFixtureReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func legacyFixtureComplete(text string) string {
	b, _ := json.Marshal(map[string]any{"candidates": []any{
		map[string]any{"finishReason": "STOP", "content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": text}}}},
	}})
	return string(b)
}

func TestLegacyOptIn_StaleAmbientKeyPreservesPassiveRules(t *testing.T) {
	for _, name := range legacyGeminiEnv {
		t.Setenv(name, "")
	}
	t.Setenv("GEMINI_API_KEY", legacyFixtureKey)
	cfg := core.DefaultConfig()
	e := New()
	e.httpClient.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Error("passive start must not contact a provider")
		return nil, errors.New("inert fixture")
	})
	if err := e.Start(context.Background(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Stop() })
	if e.enabled || e.legacyKey != "" {
		t.Fatal("an ambient key must not start legacy cloud analysis without explicit opt-in")
	}
	if e.correlator == nil {
		t.Fatal("leaving cloud off must not remove local correlation")
	}
}

func TestLegacyOptIn_ConfigurationGuards(t *testing.T) {
	for name, settings := range map[string]map[string]any{
		"wrong provider path": {"legacy_gemini": true, "api_base_url": "https://generativelanguage.googleapis.com/v1beta"},
		"quoted flag":         {"legacy_gemini": "true"},
		"mixed selection":     {"legacy_gemini": true, "llama_cpp": map[string]any{"endpoint": "http://127.0.0.1:8080", "model": "loaded-local"}},
		"empty model":         {"legacy_gemini": true, "triage_model": ""},
		"typo":                {"legacy-gemini": true},
	} {
		t.Run(name, func(t *testing.T) {
			if ValidateAdvisorySelectors(settings) == nil {
				t.Fatal("expected an explicit configuration error without sending anything")
			}
		})
	}
	if err := ValidateAdvisorySelectors(map[string]any{"legacy_gemini": true}); err != nil {
		t.Fatalf("documented default Google route rejected: %v", err)
	}
	if err := ValidateAdvisorySelectors(map[string]any{"legacy_gemini": false, "llama_cpp": map[string]any{
		"endpoint": "http://127.0.0.1:8080", "model": "loaded-local",
	}}); err != nil {
		t.Fatalf("off flag must not interfere with local mode: %v", err)
	}
}

func TestLegacyOptIn_RejectsLegacyMultiKeyProject(t *testing.T) {
	for _, name := range legacyGeminiEnv {
		t.Setenv(name, "")
	}
	t.Setenv("GEMINI_API_KEY", legacyFixtureKey)
	t.Setenv("GEMINI_API_KEY_2", "synthetic-other-key-for-this-fixture")
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"legacy_gemini": true}}
	e := New()
	if err := e.Start(context.Background(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if e.enabled || e.legacyKey != "" || e.correlator == nil {
		t.Fatal("legacy multi-key settings must stay passive with no automatic rotation")
	}
}

func TestLegacyGeminiUsesPinnedOriginAndStructuredResponse(t *testing.T) {
	e := legacyFixtureEngine(t, localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != legacyGeminiBase+"/gemini-flash-lite-latest:generateContent" ||
			req.Header.Get("x-goog-api-key") != legacyFixtureKey || req.GetBody != nil {
			t.Errorf("wrong fixed provider authority, credential location, or replay state")
		}
		var body geminiRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Store ||
			body.GenerationConfig["responseMimeType"] != "application/json" || body.GenerationConfig["responseJsonSchema"] == nil {
			t.Errorf("request must use an explicitly non-stored, schema-shaped reply")
		}
		return legacyFixtureReply(http.StatusOK, legacyFixtureComplete(`{"score":0.9,"category":"auth","is_false_positive":false}`)), nil
	}))
	got, err := e.callGemini(e.triageModel, "ordinary synthetic sign-in", 256, legacyGeminiTriageSchema)
	if err != nil || !strings.Contains(got, `"category":"auth"`) {
		t.Fatalf("ordinary completion failed: %v", err)
	}
}

func TestLegacyGeminiSingleProjectWaitsWithoutRetryOrSwapping(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var hits atomic.Int32
	e := legacyFixtureEngine(t, localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) != 1 || req.Header.Get("x-goog-api-key") != legacyFixtureKey {
			t.Error("unexpected provider call or credential")
			return legacyFixtureReply(http.StatusTooManyRequests, "{}"), nil
		}
		close(entered)
		select {
		case <-release:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		r := legacyFixtureReply(http.StatusTooManyRequests, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"private fixture diagnostic","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"120s"}]}}`)
		r.Header.Set("Retry-After", "90")
		return r, nil
	}))
	result := make(chan error, 1)
	go func() { _, err := e.callGemini(e.triageModel, "sample", 256, legacyGeminiTriageSchema); result <- err }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("admitted synthetic request did not start")
	}
	_, busy := e.callGemini(e.deepModel, "sample", 1024, legacyGeminiDeepSchema)
	close(release)
	if err := <-result; err != legacyGeminiRate || busy != legacyGeminiBusy {
		t.Fatalf("project statuses: %v / %v", err, busy)
	}
	if _, err := e.callGemini(e.deepModel, "sample", 1024, legacyGeminiDeepSchema); err != legacyGeminiCooldown {
		t.Fatalf("both lanes must honor the same project retry hint, got %v", err)
	}
	if hits.Load() != 1 || time.Until(e.legacyProject.retryAt) < 115*time.Second {
		t.Fatal("must honor the longer structured hint and not replay or rotate")
	}
}

func TestLegacyGeminiRedactsFailuresAndRejectsIncompleteReply(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"credential", http.StatusUnauthorized, `{"error":{"code":401,"message":"fixture-private-marker"}}`, legacyGeminiAuth},
		{"bad model", http.StatusNotFound, `{"error":{"code":404,"message":"fixture-private-marker"}}`, legacyGeminiConfig},
		{"billing", http.StatusPaymentRequired, "fixture-private-marker", legacyGeminiBilling},
		{"availability", http.StatusServiceUnavailable, "fixture-private-marker", legacyGeminiRemote},
		{"incomplete", http.StatusOK, `{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"{\"score\":0.1}"}]}}]}`, legacyGeminiBadReply},
		{"provider refusal", http.StatusOK, `{"promptFeedback":{"blockReason":"SAFETY"},"candidates":[]}`, legacyGeminiBadReply},
		{"wrong wire", http.StatusOK, "fixture-private-marker", legacyGeminiBadReply},
		{"unstructured fence", http.StatusOK, legacyFixtureComplete("```json\n{}\n```"), legacyGeminiBadReply},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hits := 0
			e := legacyFixtureEngine(t, localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				hits++
				return legacyFixtureReply(tt.status, tt.body), nil
			}))
			if out, err := e.callGemini(e.triageModel, "sample", 256, legacyGeminiTriageSchema); out != "" || err != tt.want || hits != 1 {
				t.Fatalf("expected one redacted %v, got %q / %v (%d requests)", tt.want, out, err, hits)
			}
		})
	}
}

func TestLegacyGeminiDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	e := legacyFixtureEngine(t, localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		hits++
		r := legacyFixtureReply(http.StatusTemporaryRedirect, "{}")
		r.Header.Set("Location", legacyGeminiBase+"/gemini-other:generateContent")
		return r, nil
	}))
	if _, err := e.callGemini(e.triageModel, "sample", 256, legacyGeminiTriageSchema); err != legacyGeminiRemote || hits != 1 {
		t.Fatalf("redirect must not be followed: %v (%d requests)", err, hits)
	}
}

func TestOpenRouterFreeAdmissionRemainsClosed(t *testing.T) {
	for _, model := range []string{"fixture/known-model:free", "openrouter/free", "openrouter/auto"} {
		if ValidOpenRouterAdvisorySelection(model, "fixture/endpoint") {
			t.Fatalf("production admission must not allow %s", model)
		}
		got, err := openRouterUserCatalogIDs([]byte(`{"data":[{"id":"` + model + `"},{"id":"fixture/known-model"}]}`))
		if err != nil || len(got) != 1 || got[0] != "fixture/known-model" {
			t.Fatalf("metadata-only listing must preserve eligibility: got %v, err %v", got, err)
		}
	}
}

func TestLegacyGeminiRejectsInvalidAdvisoryShapesWithoutUntrustedErrors(t *testing.T) {
	event := core.NewSecurityEvent("auth_fortress", "auth_failure", core.SeverityHigh, "ordinary fixture")
	for _, tt := range []struct {
		name string
		text string
		deep bool
	}{
		{"triage required false boolean", `{"score":0.9,"category":"auth"}`, false},
		{"triage unit score", `{"score":1.1,"category":"auth","is_false_positive":false}`, false},
		{"triage nonempty category", `{"score":0,"category":" ","is_false_positive":false}`, false},
		{"triage incorrect score type", `{"score":"synthetic-diagnostic","category":"auth","is_false_positive":false}`, false},
		{"deep required score", `{"classification":"auth","summary":"review","attack_chain":"","recommendations":[]}`, true},
		{"deep unit score", `{"threat_level":2,"classification":"auth","summary":"review","attack_chain":"","recommendations":[]}`, true},
		{"deep required summary", `{"threat_level":0.9,"classification":"auth","attack_chain":"","recommendations":[]}`, true},
		{"deep required action field", `{"threat_level":0.9,"classification":"auth","summary":"review","attack_chain":null,"recommendations":[]}`, true},
		{"deep required recommendation list", `{"threat_level":0.9,"classification":"auth","summary":"review","attack_chain":"","recommendations":null}`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := legacyFixtureEngine(t, localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				return legacyFixtureReply(http.StatusOK, legacyFixtureComplete(tt.text)), nil
			}))
			var err error
			if tt.deep {
				_, err = e.runDeepAnalysis(&analysisRequest{events: []*core.SecurityEvent{event}, category: "auth", triageScore: .9})
			} else {
				_, _, err = e.runTriage(event)
			}
			if err != legacyGeminiBadReply {
				t.Errorf("expected a neutral advisory schema failure, got %v", err)
			}
		})
	}
}
