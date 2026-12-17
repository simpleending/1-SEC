package aiengine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// These hand-written envelopes vary ordinary non-authoritative metadata and
// response shapes. They are not captures from installed runtime versions.
const localHTTPFixtureLlama = `{"id":"fixture-llama","object":"chat.completion","created":1,"model":"fixture-local-alias","system_fingerprint":"fixture-build","timings":{"prompt_n":9},"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"review_focus\":\"check_identity_scope\"}"}}],"usage":{"prompt_tokens":9,"completion_tokens":8,"total_tokens":17}}`
const localHTTPFixtureOllama = `{"id":"fixture-ollama","object":"chat.completion","model":"fixture-small:reviewed","choices":[{"finish_reason":"stop","index":0,"message":{"content":"{\"review_focus\":\"check_source_coverage\"}","role":"assistant"}}],"usage":{"prompt_tokens":11,"completion_tokens":6,"total_tokens":17}}`
const localHTTPFixtureStudio = `{"choices":[{"logprobs":null,"index":0,"message":{"role":"assistant","content":"{\"review_focus\":\"check_change_context\"}","refusal":null},"finish_reason":"stop"}],"model":"fixture-local-alias","id":"fixture-studio","object":"chat.completion","created":2}`
const localHTTPFixtureMLX = `{"model":"default_model","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"review_focus\":\"insufficient_evidence\"}","tool_calls":[],"function_call":null}}]}`

// TestLocalProfilesUseBoundedHTTPWireInMemory keeps the real HTTP transport,
// request serialization and response decoder. Its only dial implementation
// creates an in-process pipe; it cannot resolve a name or open a socket.
func TestLocalProfilesUseBoundedHTTPWireInMemory(t *testing.T) {
	for _, tc := range []struct {
		name, runtime, addr, body, media, focus, reason string
	}{
		{"llama_cpp", "llama_cpp", "127.0.0.1:18181", localHTTPFixtureLlama, "application/json", "check_identity_scope", ""},
		{"ollama", "ollama", "[::1]:18181", localHTTPFixtureOllama, "application/json", "check_source_coverage", ""},
		{"lm_studio", "lm_studio", "127.0.0.1:18181", localHTTPFixtureStudio, "application/json; charset=utf-8", "check_change_context", ""},
		{"mlx_lm", "mlx_lm", "[::1]:18181", localHTTPFixtureMLX, "application/json", "insufficient_evidence", ""},
		{"valid_json_wrong_media", "llama_cpp", "127.0.0.1:18181", localHTTPFixtureLlama, "text/plain", "", "reply_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var model string
			fields := map[string]any{"endpoint": "http://" + tc.addr}
			for _, profile := range localSmokeProfiles {
				if profile.name == tc.runtime {
					model = profile.model
					fields["model"] = model
					if profile.confirm {
						fields["confirm_isolated_runtime"] = true
					}
					break
				}
			}
			cfg, capability, err := inspectLocalAdvisory(map[string]any{tc.runtime: fields})
			if model == "" || err != nil || capability.runtime != tc.runtime || capability.state != localAdvisoryConfiguredUnprobed {
				t.Fatal("synthetic config should select only the exact unprobed local runtime")
			}
			a := newLocalAdvisory(cfg)
			defer a.client.CloseIdleConnections()
			tr, ok := a.client.Transport.(*http.Transport)
			if !ok || tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.MaxConnsPerHost != 1 ||
				tr.MaxResponseHeaderBytes != localAdvisoryMaxReply || a.client.Timeout != localAdvisoryTimeout || a.client.Jar != nil {
				t.Fatal("unexpected local HTTP transport boundary")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			dl, _ := ctx.Deadline()
			done := make(chan error, 1)
			var dials atomic.Int32
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) != 1 || network != "tcp" || addr != tc.addr {
					return nil, errors.New("synthetic HTTP dial changed the fixed origin")
				}
				client, peer := net.Pipe()
				if client.SetDeadline(dl) != nil || peer.SetDeadline(dl) != nil {
					client.Close()
					peer.Close()
					return nil, errors.New("could not bound the in-memory HTTP pipe")
				}
				go func() {
					err := localFixtureReadWriteHTTP(peer, tc.addr, model, tc.media, tc.body)
					if closeErr := peer.Close(); err == nil && closeErr != nil {
						err = errors.New("synthetic HTTP peer did not close cleanly")
					}
					done <- err
				}()
				return client, nil
			}

			schema, exists := core.EventSchemaMap()["auth_failure"]
			if !exists || schema.Type != "auth_failure" || schema.Category != "auth" || core.SeverityLow.String() != "LOW" {
				t.Fatal("registered structural event changed")
			}
			fact := localAdvisoryFact{Type: schema.Type, Category: schema.Category, Severity: core.SeverityLow.String()}
			focus, reason := a.review(ctx, fact)
			if dials.Load() != 1 {
				t.Fatalf("expected one in-memory dial, not %d", dials.Load())
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("synthetic peer did not complete its bounded exchange")
			}
			if focus != tc.focus || reason != tc.reason {
				t.Fatal("HTTP decoding did not return the exact allowlisted outcome")
			}
		})
	}
}

func localFixtureReadWriteHTTP(conn net.Conn, addr, model, media, body string) error {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return errors.New("invalid HTTP request on the synthetic wire")
	}
	defer req.Body.Close()
	if req.Method != http.MethodPost || req.RequestURI != "/v1/chat/completions" || req.Host != addr ||
		req.ContentLength <= 0 || req.ContentLength > 2048 ||
		req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Accept") != "application/json" ||
		req.Header.Get("Authorization") != "" || req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("Cookie") != "" {
		return errors.New("synthetic wire did not receive the bounded and unauthenticated local POST")
	}
	var wire struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
		Stream    *bool  `json:"stream"`
		Messages  []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, 2049))
	if err != nil || int64(len(data)) != req.ContentLength || json.Unmarshal(data, &wire) != nil ||
		wire.Model != model || wire.MaxTokens != localAdvisoryMaxTokens || wire.Stream == nil || *wire.Stream ||
		len(wire.Messages) != 2 || wire.Messages[0].Role != "system" || wire.Messages[1].Role != "user" ||
		wire.Messages[1].Content != `{"type":"auth_failure","category":"auth","severity":"LOW"}` {
		return errors.New("synthetic wire did not receive the bounded nonstreaming fixture")
	}
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", media, len(body), body); err != nil {
		return errors.New("synthetic peer could not write the complete HTTP response")
	}
	return nil
}
