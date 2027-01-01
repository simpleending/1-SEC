package aiengine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestLocalProfilesRequireOnePinnedIsolatedRuntime(t *testing.T) {
	for _, key := range []string{"Ollama", "LLAMA_CPP", "mlx_lm "} {
		if selected, err := ValidateLocalAdvisorySettings(map[string]any{key: nil}); !selected || err == nil {
			t.Errorf("mistyped local selector %q must not activate legacy mode", key)
		}
	}
	for _, tc := range []struct{ provider, badModel string }{
		{"ollama", "qwen3:cloud"}, {"ollama", "remote/example:8b"}, {"ollama", "qwen3:latest"},
		{"lm_studio", "publisher/model"}, {"mlx_lm", "mlx-community/model"}, {"mlx_lm", "different_alias"},
	} {
		raw := map[string]any{"endpoint": "http://[::1]:18181", "model": tc.badModel, "confirm_isolated_runtime": true}
		if selected, err := ValidateLocalAdvisorySettings(map[string]any{tc.provider: raw}); !selected || err == nil {
			t.Errorf("%s must reject unsafe or unsupported model selection", tc.provider)
		}
	}
	for _, tc := range []struct{ provider, model string }{
		{"ollama", "fixture:1b"}, {"lm_studio", "fixture-alias"}, {"mlx_lm", "default_model"},
	} {
		raw := map[string]any{"endpoint": "http://[::1]:18181", "model": tc.model}
		if selected, err := ValidateLocalAdvisorySettings(map[string]any{tc.provider: raw}); !selected || err == nil {
			t.Errorf("%s must remain off without explicit runtime confirmation", tc.provider)
		}
		raw["confirm_isolated_runtime"] = "true"
		if selected, err := ValidateLocalAdvisorySettings(map[string]any{tc.provider: raw}); !selected || err == nil {
			t.Errorf("%s must not coerce a string to consent", tc.provider)
		}
	}
	mixed := exampleLocalSettings("http://127.0.0.1:18181")
	mixed["ollama"] = map[string]any{"endpoint": "http://127.0.0.1:18182", "model": "fixture:1b", "confirm_isolated_runtime": true}
	if selected, err := ValidateLocalAdvisorySettings(mixed); !selected || err == nil {
		t.Fatal("only one local runtime may be selected, with no implicit preference or Gemini fallback")
	}
}

func TestLocalProfilesShareOneWireAndStrictReplyBoundary(t *testing.T) {
	for _, tc := range []struct {
		provider, model         string
		schema, cache, thinking bool
	}{
		{"llama_cpp", "fixture-alias", true, true, true},
		{"ollama", "fixture:1b", true, false, true},
		{"lm_studio", "fixture-alias", true, false, false},
		{"mlx_lm", "default_model", false, false, false},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			raw := map[string]any{"endpoint": "http://[::1]:18181", "model": tc.model}
			if tc.provider != "llama_cpp" {
				raw["confirm_isolated_runtime"] = true
			}
			cfg, selected, err := parseLocalAdvisorySettings(map[string]any{tc.provider: raw})
			if !selected || err != nil {
				t.Fatalf("expected valid fixture config: %v", err)
			}
			a := newLocalAdvisory(cfg)
			calls := 0
			a.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				body, err := io.ReadAll(req.Body)
				req.Body.Close()
				var wire map[string]json.RawMessage
				if err != nil || json.Unmarshal(body, &wire) != nil || req.Method != http.MethodPost ||
					req.URL.String() != "http://[::1]:18181/v1/chat/completions" ||
					localJSONString(wire["model"]) != tc.model || string(wire["max_tokens"]) != "64" ||
					string(wire["stream"]) != "false" || wire["tools"] != nil || req.GetBody != nil {
					t.Fatal("profile changed the shared fixed route, model or cap")
				}
				if (wire["response_format"] != nil) != tc.schema || (wire["cache_prompt"] != nil) != tc.cache ||
					(wire["reasoning_effort"] != nil) != tc.thinking {
					t.Fatal("profile sent unsupported or missing capability hints")
				}
				return localFixtureResponse(http.StatusOK, strings.Replace(exampleLocalReply, "fixture-alias", tc.model, 1)), nil
			})
			got, reason := a.review(context.Background(), localAdvisoryFact{Type: "auth_failure"})
			if got != "check_identity_scope" || reason != "" || calls != 1 {
				t.Fatalf("unexpected synthetic result: %q/%q (%d calls)", got, reason, calls)
			}
			if chatBoundedReply([]byte(exampleLocalReply), "wrong-receipt", advisoryMaxText, localSignalFocus) != "" {
				t.Fatal("no profile may accept a missing or changed model label")
			}
		})
	}
}
