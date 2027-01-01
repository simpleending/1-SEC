package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const openRouterAdvisoryKeyURL = "https://" + openRouterSmokeOrigin + "/api/v1/key"

func (a *openRouterAdvisory) review(ctx context.Context, fact localAdvisoryFact) (string, OpenRouterAdvisoryStatus) {
	return a.reviewInput(ctx, func() ([]byte, bool) {
		schema, ok := a.schemas[fact.Type]
		if !ok || fact.Category != schema.Category || !openRouterAdvisorySeverity(fact.Severity) {
			return nil, false
		}
		return openRouterAdvisoryBody(a.cfg, fact), true
	})
}

func (a *openRouterAdvisory) reviewPurpose(ctx context.Context, input directAdvisoryInput) (string, OpenRouterAdvisoryStatus) {
	return a.reviewInput(ctx, func() ([]byte, bool) {
		if !validDirectAdvisoryInput(input) {
			return nil, false
		}
		canonical, err := json.Marshal(input)
		if err != nil {
			return nil, true
		}
		return openRouterAdvisoryWireBody(a.cfg, canonical, "Review the registered signals for the specified purpose. Return one approved review focus only; do not declare an incident or direct an action."), true
	})
}

func (a *openRouterAdvisory) reviewInput(ctx context.Context, prepare func() ([]byte, bool)) (string, OpenRouterAdvisoryStatus) {
	return a.reviewBounded(ctx, prepare, openRouterAdvisoryReply, nil)
}

func (a *openRouterAdvisory) reviewBounded(ctx context.Context, prepare func() ([]byte, bool), replyFn func([]byte, OpenRouterAdvisoryConfig, int64) string, before func(context.Context) bool) (string, OpenRouterAdvisoryStatus) {
	unavailable := func(reason string, verified bool) (string, OpenRouterAdvisoryStatus) {
		return "", OpenRouterAdvisoryStatus{State: "unavailable", Reason: reason, CredentialVerified: verified}
	}
	if ctx == nil || ctx.Err() != nil || a.source == nil {
		return unavailable("credential_source_unavailable", false)
	}
	if !a.cfg.ZDRPolicyReviewed {
		return unavailable("zdr_only_policy_review_required", false)
	}
	body, admitted := prepare()
	if !admitted {
		return unavailable("event_not_admitted", false)
	}
	if len(body) == 0 || ctx.Err() != nil {
		return unavailable("request_not_prepared", false)
	}
	reserve := a.cfg.reserveMicros()
	if reserve > a.cfg.KeyLimitMicros-a.reserved.Load() {
		return unavailable("budget_exhausted", false)
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.bounds().timeout)
	defer cancel()

	key, err := a.source(ctx)
	defer clear(key)
	if err == errAdvisoryCredentialReused {
		return unavailable("credential_assigned_to_other_purpose", false)
	}
	if err != nil || ctx.Err() != nil || !openRouterKeyShape.Match(key) {
		return unavailable("credential_unavailable", false)
	}
	metadata, reason := a.exchange(ctx, key, http.MethodGet, openRouterAdvisoryKeyURL, nil)
	if reason != "" {
		return unavailable(reason, false)
	}
	verified, budget := openRouterAdvisoryKeyBudget(metadata, a.cfg.KeyLimitMicros, reserve, a.now())
	clear(metadata)
	if !verified {
		return unavailable("dedicated_capped_key_not_verified", false)
	}
	if !budget {
		return unavailable("budget_exhausted", true)
	}
	if !a.freshAdvisoryRoute(ctx) {
		return unavailable("exact_route_policy_or_price_unavailable", true)
	}
	if ctx.Err() != nil {
		return unavailable("request_not_prepared", true)
	}
	// A POST is charged conservatively before dispatch. The reservation is
	// never refunded on timeout or malformed output; the separately observed
	// upstream non-resetting key cap survives this engine process.
	if (before != nil && !before(ctx)) || !a.reserve(reserve) {
		return unavailable("budget_exhausted", true)
	}
	reply, reason := a.exchange(ctx, key, http.MethodPost, openRouterSmokeEndpoint, body)
	if reason != "" {
		return unavailable(reason, true)
	}
	defer clear(reply)
	focus := replyFn(reply, a.cfg, reserve)
	if ctx.Err() != nil || focus == "" {
		return unavailable("advisory_reply_rejected", true)
	}
	return focus, OpenRouterAdvisoryStatus{State: "verified_reply", Reason: "advisory_reply_verified", CredentialVerified: true, RuntimeVerified: true}
}

// Require fresh exact public endpoint policy and price metadata. This is
// separate from the administrator's account policy review, which a standard
// inference key does not prove. No key, event, or selected model is sent to
// this public list endpoint. Reuse a positive result for at most one minute.
func (a *openRouterAdvisory) freshAdvisoryRoute(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	started := a.now()
	if prior := a.routeObserved.Load(); prior != nil {
		if age := started.Sub(*prior); age >= 0 && age < openRouterAdvisoryRouteTTL {
			return true
		}
		a.routeObserved.Store(nil)
	}
	catalog := OpenRouterCatalog{client: a.client}
	body, responseAge, err := catalog.getMetadata(ctx, openRouterZDREndpointsURL, nil)
	if err != nil {
		return false
	}
	routes, err := openRouterPublicZDRRoutes(body, a.cfg.Model)
	clear(body)
	observed := started.Add(-responseAge)
	age := a.now().Sub(observed)
	if err != nil || ctx.Err() != nil || age < 0 || age >= openRouterAdvisoryRouteTTL {
		return false
	}
	for _, route := range routes {
		if route.Model == a.cfg.Model && route.ProviderSlug == a.cfg.ProviderSlug && route.ProviderName == a.cfg.ProviderName &&
			route.PromptMicrosPerMillion <= a.cfg.PromptMicrosPerMillion &&
			route.CompletionMicrosPerMillion <= a.cfg.CompletionMicrosPerMillion && route.RequestMicros <= a.cfg.RequestMicros {
			a.routeObserved.Store(&observed)
			return true
		}
	}
	return false
}

func (a *openRouterAdvisory) reserve(n int64) bool {
	if n <= 0 {
		return false
	}
	for {
		used := a.reserved.Load()
		if n > a.cfg.KeyLimitMicros-used {
			return false
		}
		if a.reserved.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

func openRouterAdvisorySeverity(value string) bool {
	switch value {
	case core.SeverityLow.String(), core.SeverityMedium.String(), core.SeverityHigh.String(), core.SeverityCritical.String():
		return true
	default:
		return false
	}
}

func (a *openRouterAdvisory) exchange(ctx context.Context, key []byte, method, endpoint string, body []byte) ([]byte, string) {
	switch {
	case method == http.MethodGet && endpoint == openRouterAdvisoryKeyURL && len(body) == 0,
		method == http.MethodPost && endpoint == openRouterSmokeEndpoint && len(body) > 0 && len(body) <= a.cfg.bounds().request:
	default:
		return nil, "request_not_prepared"
	}
	var requestBody io.Reader
	if method == http.MethodPost {
		requestBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, requestBody)
	if err != nil || ctx.Err() != nil {
		return nil, "request_not_prepared"
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-OpenRouter-Metadata", "enabled")
	}
	req.Header.Set("Authorization", "Bearer "+string(key))
	defer req.Header.Del("Authorization")
	res, err := a.client.Do(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return nil, "provider_unreachable"
	}
	defer res.Body.Close()
	if reason := advisoryHTTPReason(res.StatusCode); reason != "" {
		return nil, reason
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return nil, "provider_reply_invalid"
	}
	data, err := core.ReadBoundedResponse(res.Body, int64(a.cfg.answer().reply))
	if err != nil || ctx.Err() != nil {
		clear(data)
		return nil, "provider_reply_invalid"
	}
	return data, ""
}

func openRouterAdvisoryKeyBudget(data []byte, cap, reserve int64, now time.Time) (verified, admitted bool) {
	envelope := exactLocalObject(data, "data", "error")
	if !localFieldEmpty(envelope["error"], "") {
		return false, false
	}
	budget := exactLocalObject(envelope["data"], "limit", "limit_remaining", "limit_reset", "is_management_key", "is_provisioning_key", "expires_at")
	if string(budget["limit_reset"]) != "null" || string(budget["is_management_key"]) != "false" || string(budget["is_provisioning_key"]) != "false" {
		return false, false
	}
	if expires := budget["expires_at"]; expires != nil && string(expires) != "null" {
		at, err := time.Parse(time.RFC3339Nano, localJSONString(expires))
		if err != nil || !now.Before(at) {
			return false, false
		}
	}
	decimal := func(raw json.RawMessage) *big.Rat {
		if len(raw) > 48 || !openRouterCostNumber.Match(raw) {
			return nil
		}
		v, ok := new(big.Rat).SetString(string(raw))
		if !ok {
			return nil
		}
		return v
	}
	ceiling, remaining := decimal(budget["limit"]), decimal(budget["limit_remaining"])
	if cap <= 0 || reserve <= 0 || ceiling == nil || remaining == nil || ceiling.Sign() != 1 ||
		ceiling.Cmp(big.NewRat(cap, 1_000_000)) > 0 || remaining.Cmp(ceiling) > 0 {
		return false, false
	}
	return true, remaining.Cmp(big.NewRat(reserve, 1_000_000)) >= 0
}

func openRouterAdvisoryBody(cfg OpenRouterAdvisoryConfig, fact localAdvisoryFact) []byte {
	input, err := json.Marshal(fact)
	if err != nil {
		return nil
	}
	return openRouterAdvisoryWireBody(cfg, input, "Choose one allowed review focus for a registered signal. Do not infer an incident or direct any action.")
}

func openRouterAdvisoryWireBody(cfg OpenRouterAdvisoryConfig, input []byte, instructions string) []byte {
	return routerBoundedBody(cfg, input, instructions, localAdvisorySchema)
}
func routerBoundedBody(cfg OpenRouterAdvisoryConfig, input []byte, instructions, schema string) []byte {
	if len(input) == 0 || len(input) > cfg.bounds().data {
		return nil
	}
	dollars := func(micros int64) json.Number {
		return json.Number(fmt.Sprintf("%d.%06d", micros/1_000_000, micros%1_000_000))
	}
	request, err := json.Marshal(map[string]any{
		"model": cfg.Model, "stream": false, "max_tokens": cfg.answer().tokens,
		"messages": []map[string]string{
			{"role": "system", "content": instructions},
			{"role": "user", "content": string(input)},
		},
		"response_format": json.RawMessage(schema),
		"reasoning":       map[string]any{"effort": "none", "exclude": true},
		"usage":           map[string]bool{"include": true},
		"provider": map[string]any{
			"only": []string{cfg.ProviderSlug}, "allow_fallbacks": false, "require_parameters": true,
			"data_collection": "deny", "zdr": true,
			"max_price": map[string]json.Number{
				"prompt": dollars(cfg.PromptMicrosPerMillion), "completion": dollars(cfg.CompletionMicrosPerMillion),
				"request": dollars(cfg.RequestMicros),
			},
		},
	})
	if err != nil || len(request) > cfg.bounds().request {
		return nil
	}
	return request
}

func openRouterAdvisoryReply(body []byte, cfg OpenRouterAdvisoryConfig, reserve int64) string {
	return routerBoundedReply(body, cfg, reserve, localSignalFocus)
}
func routerBoundedReply(body []byte, cfg OpenRouterAdvisoryConfig, reserve int64, accept func(string) string) string {
	reply := exactLocalObject(body, "model", "provider", "choices", "usage", "openrouter_metadata", "error")
	if localJSONString(reply["provider"]) != cfg.ProviderName ||
		!openRouterRouteReported(reply["openrouter_metadata"], cfg.Model, cfg.ProviderName) {
		return ""
	}
	var choices []json.RawMessage
	if json.Unmarshal(reply["choices"], &choices) != nil || len(choices) != 1 {
		return ""
	}
	choice := exactLocalObject(choices[0], "message", "finish_reason", "native_finish_reason")
	message := exactLocalObject(choice["message"], "role", "content", "tool_calls", "function_call", "refusal", "reasoning", "reasoning_details", "audio", "images")
	if message == nil || !localFieldEmpty(message["reasoning"], "") || !localFieldEmpty(message["reasoning_details"], "[]") ||
		!localFieldEmpty(message["audio"], "") || !localFieldEmpty(message["images"], "[]") {
		return ""
	}
	use := exactLocalObject(reply["usage"], "prompt_tokens", "completion_tokens", "total_tokens", "cost", "is_byok")
	if byok := use["is_byok"]; byok != nil && string(byok) != "false" {
		return ""
	}
	in, inErr := strconv.ParseInt(string(use["prompt_tokens"]), 10, 64)
	out, outErr := strconv.ParseInt(string(use["completion_tokens"]), 10, 64)
	total, totalErr := strconv.ParseInt(string(use["total_tokens"]), 10, 64)
	if inErr != nil || outErr != nil || totalErr != nil || in < 1 || in > int64(cfg.bounds().tokens) ||
		out < 1 || out > int64(cfg.answer().tokens) || total != in+out || !openRouterCostWithinReserve(use["cost"], reserve) {
		return ""
	}
	return chatBoundedReply(body, cfg.Model, cfg.answer().text, accept)
}
