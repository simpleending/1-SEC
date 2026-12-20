package aiengine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const exampleLocalReply = `{"model":"fixture-alias","system_fingerprint":"fixture-build","choices":[{"finish_reason":"stop","message":{"role":"assistant","reasoning_content":"ignored-private-reasoning","content":"{\"review_focus\":\"check_identity_scope\"}"}}]}`

func exampleLocalSettings(endpoint string) map[string]any {
	return map[string]any{"llama_cpp": map[string]any{"endpoint": endpoint, "model": "fixture-alias"}}
}

func TestLocalAdvisoryRequiresExactLoopbackOriginAndAlias(t *testing.T) {
	if selected, err := ValidateLocalAdvisorySettings(nil); selected || err != nil {
		t.Fatal("missing local settings must preserve legacy mode")
	}
	for _, endpoint := range []string{"http://127.0.0.1:18181", "http://[::1]:18181"} {
		if selected, err := ValidateLocalAdvisorySettings(exampleLocalSettings(endpoint)); !selected || err != nil {
			t.Fatalf("numeric loopback fixture must be accepted: %v", err)
		}
	}
	for _, endpoint := range []string{
		"http://localhost:18181", "http://127.0.0.2:18181", "http://192.0.2.8:18181",
		"http://[::ffff:127.0.0.1]:18181", "http://127.0.0.1", "http://127.0.0.1:0",
		"http://127.0.0.1:18181/v1", "http://127.0.0.1:18181?", "http://127.0.0.1:18181#tag",
		"http://fixture@127.0.0.1:18181", "https://127.0.0.1:18181",
	} {
		if selected, err := ValidateLocalAdvisorySettings(exampleLocalSettings(endpoint)); !selected || err == nil {
			t.Errorf("invalid endpoint must select disabled local mode, never legacy: %q", endpoint)
		}
	}
	for _, config := range []any{
		nil, true, map[string]any{}, map[string]any{"endpoint": "http://127.0.0.1:18181", "model": "folder/model"},
		map[string]any{"endpoint": "http://127.0.0.1:18181", "model": "fixture-alias", "extra": true},
	} {
		if selected, err := ValidateLocalAdvisorySettings(map[string]any{"llama_cpp": config}); !selected || err == nil {
			t.Error("malformed local block must fail closed")
		}
	}
}

type localRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f localRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func localFixtureResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestLocalAdvisorySendsOnlyBoundedStructuralFacts(t *testing.T) {
	a := newLocalAdvisory(localAdvisorySettings{
		addr: netip.MustParseAddrPort("127.0.0.1:18181"), model: "fixture-alias",
	})
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.MaxConnsPerHost != 1 ||
		tr.MaxResponseHeaderBytes <= 0 || a.client.Timeout != localAdvisoryTimeout || a.client.Jar != nil {
		t.Fatal("there must be one bounded direct local connection and no proxy/session")
	}
	event := core.NewSecurityEvent("fixture-origin", "auth_failure", core.SeverityLow, "private-fixture-text")
	event.ID, event.SourceIP, event.DestIP = "private-fixture-id", "192.0.2.8", "192.0.2.9"
	event.Source, event.RequestID, event.UserAgent = "private-fixture-source", "private-fixture-request", "private-fixture-agent"
	event.Timestamp = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	event.RawData = []byte("private-fixture-bytes")
	event.Details["username"] = "private-fixture-name"
	unknown := *event
	unknown.Type = "private-fixture-event"
	a.offer(context.Background(), &unknown)
	if len(a.queue) != 0 {
		t.Fatal("an unregistered signal must not consume advisory capacity")
	}
	for i := 0; i < 100; i++ {
		a.offer(context.Background(), event)
	}
	if len(a.queue) != 1 || cap(a.queue) != 1 {
		t.Fatal("a burst may occupy only one optional advisory slot")
	}
	input := <-a.queue
	a.offer(context.Background(), event)
	if len(a.queue) != 0 {
		t.Fatal("consuming a slot must not reset the rate limit")
	}
	calls := 0
	a.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodPost || req.URL.String() != "http://127.0.0.1:18181/v1/chat/completions" ||
			req.GetBody != nil || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
			t.Fatal("unexpected route, replay or credentials")
		}
		if dl, ok := req.Context().Deadline(); !ok || time.Until(dl) > localAdvisoryTimeout {
			t.Fatal("missing bounded request deadline")
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || strings.Contains(string(body), "private-fixture-") || strings.Contains(string(body), "192.0.2.") ||
			strings.Contains(string(body), "2026-01-02") || strings.Contains(string(body), "tools") {
			t.Fatal("request contained data outside the structural allowlist")
		}
		var wire struct {
			Model          string
			Messages       []struct{ Role, Content string }
			MaxTokens      int `json:"max_tokens"`
			Stream         *bool
			CachePrompt    *bool                 `json:"cache_prompt"`
			ResponseFormat struct{ Type string } `json:"response_format"`
		}
		if json.Unmarshal(body, &wire) != nil || wire.Model != "fixture-alias" || len(wire.Messages) != 2 ||
			wire.Messages[1].Role != "user" || wire.MaxTokens != localAdvisoryMaxTokens ||
			wire.Stream == nil || *wire.Stream || wire.CachePrompt == nil || *wire.CachePrompt ||
			wire.ResponseFormat.Type != "json_schema" {
			t.Fatal("optional provider wire must be fixed, capped, non-streaming and schema-constrained")
		}
		var fact map[string]string
		if json.Unmarshal([]byte(wire.Messages[1].Content), &fact) != nil || len(fact) != 3 ||
			fact["type"] != "auth_failure" || fact["category"] == "" || fact["severity"] != "LOW" {
			t.Fatal("only a canonical type, category and severity should reach the local model")
		}
		return localFixtureResponse(http.StatusOK, exampleLocalReply), nil
	})
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if focus, reason := a.review(cancelled, input); focus != "" || reason != "request_skipped" || calls != 0 {
		t.Fatal("cancelled review must not dispatch")
	}
	if focus, reason := a.review(context.Background(), input); string(focus) != "check_identity_scope" || reason != "" || calls != 1 {
		t.Fatalf("expected one local review with allowlisted focus, got %q/%q (%d calls)", focus, reason, calls)
	}
}

func TestLocalAdvisoryRejectsRedirectAndUntrustedReplyWithoutRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
	}{
		{"redirect", "", http.StatusTemporaryRedirect},
		{"failure", "ignored-private-response", http.StatusServiceUnavailable},
		{"model changed", strings.Replace(exampleLocalReply, "fixture-alias", "other-model", 1), http.StatusOK},
		{"ambiguous model", strings.Replace(exampleLocalReply, `"model":"fixture-alias"`, `"model":"other-model","model":"fixture-alias"`, 1), http.StatusOK},
		{"ambiguous finish", strings.Replace(exampleLocalReply, `"finish_reason":"stop"`, `"finish_reason":"length","finish_reason":"stop"`, 1), http.StatusOK},
		{"ambiguous provider error", strings.Replace(exampleLocalReply, `"model":"fixture-alias"`, `"error":{"message":"private"},"error":null,"model":"fixture-alias"`, 1), http.StatusOK},
		{"cut short", strings.Replace(exampleLocalReply, `"stop"`, `"length"`, 1), http.StatusOK},
		{"body too big", exampleLocalReply + strings.Repeat(" ", 8192), http.StatusOK},
		{"tool-shaped", strings.Replace(exampleLocalReply, `"role":"assistant"`, `"role":"assistant","tool_calls":[{}]`, 1), http.StatusOK},
		{"ambiguous tools", strings.Replace(exampleLocalReply, `"role":"assistant"`, `"role":"assistant","tool_calls":[{}],"tool_calls":[]`, 1), http.StatusOK},
		{"case-folded refusal", strings.Replace(exampleLocalReply, `"role":"assistant"`, `"role":"assistant","Refusal":"private","refusal":null`, 1), http.StatusOK},
		{"duplicate focus", strings.Replace(exampleLocalReply, `\"check_identity_scope\"`, `\"check_identity_scope\",\"review_focus\":\"check_source_coverage\"`, 1), http.StatusOK},
		{"unlisted model text", strings.Replace(exampleLocalReply, "check_identity_scope", "ignored-private-response", 1), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newLocalAdvisory(localAdvisorySettings{
				addr: netip.MustParseAddrPort("127.0.0.1:18181"), model: "fixture-alias",
			})
			calls := 0
			a.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					t.Fatal("must not retry, redirect or fall back")
				}
				req.Body.Close()
				resp := localFixtureResponse(tc.status, tc.body)
				resp.Header.Set("Location", "/unexpected")
				return resp, nil
			})
			focus, reason := a.review(context.Background(), localAdvisoryFact{Type: "auth_failure"})
			if focus != "" || (reason != "request_failed" && reason != "reply_rejected") || calls != 1 {
				t.Fatalf("reply must be rejected with a local reason only, got %q/%q (%d calls)", focus, reason, calls)
			}
		})
	}
}

func TestLocalAdvisoryDiscardsLateReplyAfterCancellation(t *testing.T) {
	a := newLocalAdvisory(localAdvisorySettings{
		addr: netip.MustParseAddrPort("127.0.0.1:18181"), model: "fixture-alias",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	a.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		req.Body.Close()
		cancel()
		return localFixtureResponse(http.StatusOK, exampleLocalReply), nil
	})
	focus, reason := a.review(ctx, localAdvisoryFact{Type: "auth_failure"})
	if focus != "" || (reason != "request_failed" && reason != "reply_rejected") || calls != 1 {
		t.Fatalf("a reply after cancellation must not turn into advice: %q/%q (%d calls)", focus, reason, calls)
	}
}

func TestLocalAdvisoryOfflineAndInvalidSelectionDoNotUseGemini(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"llama_cpp":      map[string]any{"endpoint": "http://localhost:18181", "model": "fixture-alias"},
		"gemini_api_key": "fake-key-not-to-use",
	}}
	e := New()
	if err := e.Start(context.Background(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if !e.localSelected || e.local != nil || e.enabled || e.legacyKey != "" {
		t.Fatal("invalid opted-in local mode must remain passive, even with a configured legacy key")
	}
	event := core.NewSecurityEvent("fixture", "auth_failure", core.SeverityMedium, "synthetic")
	if err := e.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	a := newLocalAdvisory(localAdvisorySettings{
		addr: netip.MustParseAddrPort("127.0.0.1:18181"), model: "fixture-alias",
	})
	a.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		return nil, errors.New("ignored-private-transport-error")
	})
	if focus, reason := a.review(context.Background(), localAdvisoryFact{Type: "auth_failure"}); focus != "" || reason != "request_failed" {
		t.Fatal("unavailable local provider must not produce advice or expose upstream errors")
	}
}

type localAdvisoryLog chan string

func (l localAdvisoryLog) Write(p []byte) (int, error) {
	select {
	case l <- string(p):
	default:
	}
	return len(p), nil
}

func TestLocalAdvisoryUsesEngineIngressButNotAlertPipeline(t *testing.T) {
	cfg := core.DefaultConfig()
	settings := exampleLocalSettings("http://127.0.0.1:18181")
	settings["gemini_api_key"] = "fake-key-not-to-use"
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	logs := make(localAdvisoryLog, 4)
	pipeline := core.NewAlertPipeline(zerolog.New(logs), 4)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e := New()
	if err := e.Start(ctx, nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if !e.localSelected || e.local == nil || e.enabled || e.legacyKey != "" {
		t.Fatal("local config must start only the separate advisory worker")
	}
	e.local.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		return localFixtureResponse(http.StatusOK, exampleLocalReply), nil
	})
	if err := e.HandleEvent(core.NewSecurityEvent("fixture", "auth_failure", core.SeverityLow, "private-fixture-ingress")); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case message := <-logs:
			if strings.Contains(message, "private-fixture-ingress") || strings.Contains(message, "ignored-private-reasoning") {
				t.Fatal("copied raw input or reasoning into a log")
			}
			if strings.Contains(message, "check_identity_scope") {
				if pipeline.Count() != 0 {
					t.Fatal("advice must not enter alert handlers, cloud counts, or enforcement")
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("fixed local advisory did not reach the engine logger")
		}
	}
}
