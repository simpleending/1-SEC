package aiengine

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOfflineAdvisoryReasons(t *testing.T) {
	for _, provider := range []string{"openai", "anthropic", geminiDirectProvider, deepSeekDirectProvider, "openrouter"} {
		t.Run(provider, func(t *testing.T) {
			for code, want := range map[int]string{401: "credential_rejected", 402: "provider_payment_required", 403: "provider_access_denied", 429: "provider_limit_reported", 503: "provider_temporarily_unavailable", 529: "provider_temporarily_unavailable", 500: "provider_http_rejected", 200: "provider_reply_rejected"} {
				calls := 0
				client := &http.Client{Transport: localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Method != http.MethodGet {
						t.Fatal("unexpected inference")
					}
					return localFixtureResponse(code, `{"error":{"message":"private detail"}}`), nil
				})}
				if provider == "openrouter" {
					router := &openRouterAdvisory{client: client}
					raw, reason := router.exchange(context.Background(), nil, http.MethodGet, openRouterAdvisoryKeyURL, nil)
					if code == 200 {
						if valid, admit := openRouterAdvisoryKeyBudget(raw, 100, 1, time.Unix(1, 0)); valid || admit {
							t.Fatal("error envelope accepted")
						}
						if openRouterAdvisoryReply(raw, OpenRouterAdvisoryConfig{}, 1) != "" {
							t.Fatal("error produced advice")
						}
					} else if reason != want || raw != nil {
						t.Fatal(code, reason)
					}
				} else {
					p, ok := directAdvisoryProfileFor(provider)
					if !ok {
						t.Fatal(provider)
					}
					c := directAdvisoryConnection{profile: p, client: client}
					s := c.checkModel(context.Background(), nil)
					if s.Reason != want || s.State != "unavailable" || s.ModelListed || s.ReplyVerified {
						t.Fatal(code, s)
					}
				}
				if calls != 1 {
					t.Fatal("unexpected request count", calls)
				}
			}
		})
	}
}

func TestOfflineOpenRouterEligibility(t *testing.T) {
	const model = "fixture/model"
	const endpoint = "fixture/region"
	const row = `{"data":[{"model_id":"fixture/model","tag":"fixture/region","provider_name":"Fixture","safety_retention":false,"status":0,"supported_parameters":["max_tokens","response_format","structured_outputs","reasoning"],"pricing":{"prompt":"0","completion":"0","request":"0"}}]}`
	if !ValidOpenRouterAdvisorySelection(model, endpoint) {
		t.Fatal("invalid test endpoint")
	}
	for _, name := range []string{model + ":free", "openrouter/free", "openrouter/auto"} {
		choices, err := openRouterPublicZDRRoutes([]byte(strings.Replace(row, model, name, 1)), name)
		if err != nil || len(choices) != 0 || ValidOpenRouterAdvisorySelection(name, endpoint) {
			t.Fatal("free or routed variant admitted", name)
		}
	}
	for _, field := range []string{"max_tokens", "response_format", "structured_outputs", "reasoning"} {
		choices, err := openRouterPublicZDRRoutes([]byte(strings.Replace(row, field, "unavailable", 1)), model)
		if err != nil || len(choices) != 0 {
			t.Fatal("missing capability", field)
		}
	}
	routes, err := openRouterPublicZDRRoutes([]byte(row), model)
	if err != nil || len(routes) != 1 || routes[0].reserveMicros() != 1 || routes[0].ZDRPolicyReviewed {
		t.Fatal("zero price incorrectly authorized", routes, err)
	}
	fields := map[string]any{"model": model, "provider_slug": endpoint, "provider_name": "Fixture", "key_limit_micros": 100, "prompt_micros_per_million": 0, "completion_micros_per_million": 0, "request_micros": 0, "confirm_external_advisory": false, "confirm_zdr_only_policy_reviewed": true}
	cfg := map[string]any{"openrouter": fields}
	for _, consent := range []string{"confirm_external_advisory", "confirm_zdr_only_policy_reviewed"} {
		fields[consent] = false
		if _, selected, err := ValidateOpenRouterAdvisorySettings(cfg); !selected || err == nil {
			t.Fatal("missing review", consent)
		}
		fields[consent] = true
	}
	if _, selected, err := ValidateOpenRouterAdvisorySettings(cfg); !selected || err != nil {
		t.Fatal("reviewed exact route", err)
	}
}
