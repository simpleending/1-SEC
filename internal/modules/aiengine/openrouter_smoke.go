package aiengine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	openRouterSmokeOrigin          = "openrouter.ai"
	openRouterSmokeEndpoint        = "https://" + openRouterSmokeOrigin + "/api/v1/chat/completions"
	openRouterSmokeModel           = "deepseek/deepseek-v4.1-flash-1214"
	openRouterSmokePrompt          = "Return the smoke status ready"
	openRouterSmokeSecretNamespace = "1sec/openrouter-smoke/"
	openRouterSmokeTimeout         = 5 * time.Second
	openRouterSmokeMaxLifetime     = 15 * time.Minute
	openRouterSmokeInputTokens     = 1024
	openRouterSmokeOutputTokens    = 32
	openRouterSmokeReplyLimit      = 8192
	openRouterSmokeMaxChargeMicros = 20_000
)

var (
	openRouterTicketID    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	openRouterExactSlug   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}(/[a-z0-9][a-z0-9-]{0,39}){1,3}$`)
	openRouterProviderTag = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	openRouterKeyShape    = regexp.MustCompile(`^sk-or-v1-[A-Za-z0-9_-]{16,192}$`)
	openRouterCostNumber  = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,30})?([eE][+-]?[0-9]{1,2})?$`)
)

// These are facts verified by the operator before issuing this one-use ticket.
// They are not inferred from an API flag or from any synthetic smoke result.
type openRouterSmokeApproval struct {
	ID, BudgetID, CredentialMode                          string
	Model, EndpointSlug, ReplyProvider, SecretRef         string
	Purpose                                               openRouterPurpose
	ApprovedAt, ExpiresAt                                 time.Time
	SyntheticConsent, RouteReviewed, ZDROnlyReviewed      bool
	CappedDedicatedKeyReviewed, BilledTokenBoundsReviewed bool
	PromptMicrosPerMillion, OutputMicrosPerMillion        int64
	RequestMicros, KeyCapMicros, AuthorizedMicros         int64
}

// OpenRouterPilotReceipt contains only the outcome and fixed reason codes.
type OpenRouterPilotReceipt struct {
	AttemptStarted bool   `json:"attempt_started"`
	Disposition    string `json:"disposition"`
	Reason         string `json:"reason"`
}

// The caller must bind this to a protected local secret store. The resolver
// owns the returned buffer and transfers it to the runner; it is not an env
// or chat/CLI value. Nothing in the runner itself looks up any credential.
type openRouterSecretResolver func(context.Context, string) ([]byte, error)

type openRouterSmoke struct {
	client     *http.Client
	now        func() time.Time
	syncTicket func(*os.File) error // Fault seams; nil uses File.Sync.
	syncBudget func(*os.File) error
}

func newOpenRouterSmoke() *openRouterSmoke {
	dialer := &net.Dialer{Timeout: openRouterSmokeTimeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != openRouterSmokeOrigin+":443" {
				return nil, errors.New("unapproved OpenRouter destination")
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:        &tls.Config{ServerName: openRouterSmokeOrigin, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: openRouterSmokeReplyLimit,
	}
	return &openRouterSmoke{client: &http.Client{
		Transport: tr, Timeout: openRouterSmokeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, now: time.Now}
}

func (a openRouterSmokeApproval) withinWindow(now time.Time) bool {
	return !a.ApprovedAt.IsZero() && !now.Before(a.ApprovedAt) && now.Before(a.ExpiresAt) &&
		a.ExpiresAt.Sub(a.ApprovedAt) <= openRouterSmokeMaxLifetime
}

func (a openRouterSmokeApproval) reserveMicros(now time.Time) (int64, bool) {
	policy, validPurpose := a.Purpose.policy()
	if !validPurpose || a.CredentialMode != openRouterOperatorBYOK || !openRouterTicketID.MatchString(a.BudgetID) || a.BudgetID == a.ID ||
		!a.SyntheticConsent || !a.RouteReviewed || !a.ZDROnlyReviewed ||
		!a.CappedDedicatedKeyReviewed || !a.BilledTokenBoundsReviewed ||
		!openRouterTicketID.MatchString(a.ID) || a.Model != policy.model ||
		!openRouterExactSlug.MatchString(a.EndpointSlug) || !openRouterProviderTag.MatchString(a.ReplyProvider) ||
		a.SecretRef != openRouterSmokeSecretNamespace+a.ID || !a.withinWindow(now) {
		return 0, false
	}
	for _, price := range []int64{a.PromptMicrosPerMillion, a.OutputMicrosPerMillion} {
		if price < 0 || price > 1_000_000_000 {
			return 0, false
		}
	}
	if a.RequestMicros < 0 || a.RequestMicros > openRouterSmokeMaxChargeMicros ||
		a.KeyCapMicros <= 0 || a.KeyCapMicros > a.AuthorizedMicros || a.AuthorizedMicros > openRouterSmokeMaxChargeMicros {
		return 0, false
	}
	// Round each token charge up; output must include any billed reasoning.
	// The verified dedicated key cap, not provider-reported usage, is the
	// independent ceiling before egress.
	const million = 1_000_000
	reserve := (a.PromptMicrosPerMillion*policy.inputTokens+million-1)/million +
		(a.OutputMicrosPerMillion*policy.outputTokens+million-1)/million + a.RequestMicros
	return reserve, reserve > 0 && reserve <= a.KeyCapMicros
}

const openRouterSmokeResponseFormat = `{"type":"json_schema","json_schema":{"name":"one_sec_synthetic_smoke","strict":true,"schema":{"type":"object","properties":{"status":{"type":"string","enum":["ready"]}},"required":["status"],"additionalProperties":false}}}`

func openRouterSmokeBody(a openRouterSmokeApproval, policy openRouterPurposePolicy) ([]byte, error) {
	usDollars := func(micros int64) json.Number {
		return json.Number(fmt.Sprintf("%d.%06d", micros/1_000_000, micros%1_000_000))
	}
	return json.Marshal(map[string]any{
		"model": policy.model, "stream": false, "max_tokens": policy.outputTokens,
		"messages":        []map[string]string{{"role": "user", "content": openRouterSmokePrompt}},
		"response_format": json.RawMessage(openRouterSmokeResponseFormat),
		"reasoning":       map[string]any{"effort": "none", "exclude": true},
		"usage":           map[string]bool{"include": true},
		"provider": map[string]any{
			"only": []string{a.EndpointSlug}, "allow_fallbacks": false, "require_parameters": true,
			"data_collection": "deny", "zdr": true,
			"max_price": map[string]json.Number{
				"prompt": usDollars(a.PromptMicrosPerMillion), "completion": usDollars(a.OutputMicrosPerMillion),
				"request": usDollars(a.RequestMicros),
			},
		},
	})
}

// run is deliberately not registered as a CLI/API/engine action. The future
// caller must provide an approved, stable private ticket root and OS-backed
// resolver. It cannot send security events, prompts supplied by users, or tools.
func (s *openRouterSmoke) run(ctx context.Context, root *os.Root, a openRouterSmokeApproval, resolve openRouterSecretResolver, fence func(context.Context, func() bool) bool) OpenRouterPilotReceipt {
	notSent := func(reason string) OpenRouterPilotReceipt {
		return OpenRouterPilotReceipt{Disposition: "not_sent", Reason: reason}
	}
	if s == nil || s.client == nil || s.now == nil || root == nil || resolve == nil || fence == nil || ctx == nil || ctx.Err() != nil {
		return notSent("approval_required")
	}
	now := s.now()
	reserve, ok := a.reserveMicros(now)
	if !ok {
		return notSent("approval_required")
	}
	policy, _ := a.Purpose.policy() // reserveMicros has validated the selector.
	body, err := openRouterSmokeBody(a, policy)
	if err != nil || len(body) > 2048 {
		return notSent("request_not_prepared")
	}
	ctx, cancel := context.WithTimeout(ctx, min(policy.timeout, a.ExpiresAt.Sub(now)))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openRouterSmokeEndpoint, bytes.NewReader(body))
	if err != nil {
		return notSent("request_not_prepared")
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-OpenRouter-Metadata", "enabled")
	defer req.Body.Close()
	defer req.Header.Del("Authorization")
	authorize := func() bool {
		marked := false
		return fence(ctx, func() bool { marked = ctx.Err() == nil; return marked }) && marked
	}
	if !authorize() {
		return notSent("operator_authority_unavailable")
	}
	if ctx.Err() != nil || !s.consumeTicket(root, a) {
		return notSent("approval_unavailable")
	}
	// Once durably consumed, no failure refunds/rearms this approval.
	if ctx.Err() != nil {
		return notSent("request_cancelled")
	}
	if !a.withinWindow(s.now()) {
		return notSent("approval_expired")
	}
	releaseBudget, ok := s.holdBudget(root, a)
	if !ok {
		return notSent("budget_unavailable")
	}
	defer releaseBudget()
	if ctx.Err() != nil {
		return notSent("request_cancelled")
	}
	if !a.withinWindow(s.now()) {
		return notSent("approval_expired")
	}
	if !authorize() {
		return notSent("operator_authority_unavailable")
	}
	if ctx.Err() != nil {
		return notSent("request_cancelled")
	}
	key, err := resolve(ctx, a.SecretRef)
	defer clear(key)
	if err != nil || !openRouterKeyShape.Match(key) || ctx.Err() != nil {
		return notSent("credential_unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+string(key))
	clear(key)
	// One local admission ordering point under current operator and
	// installation review. Locks are released before transport begins.
	// Revocation after this stamp cannot recall dispatched bytes.
	marked := false
	if !fence(ctx, func() bool {
		marked = ctx.Err() == nil && a.withinWindow(s.now())
		return marked
	}) || !marked {
		if !a.withinWindow(s.now()) {
			return notSent("approval_expired")
		}
		if ctx.Err() != nil {
			return notSent("request_cancelled")
		}
		return notSent("operator_authority_unavailable")
	}
	res, err := s.client.Do(req)
	if err != nil || ctx.Err() != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return OpenRouterPilotReceipt{true, "indeterminate", "exchange_not_confirmed"}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return OpenRouterPilotReceipt{true, "rejected", "provider_status"}
	}
	media, _, mimeErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if mimeErr != nil || media != "application/json" {
		return OpenRouterPilotReceipt{true, "rejected", "invalid_reply"}
	}
	data, err := core.ReadBoundedResponse(res.Body, openRouterSmokeReplyLimit)
	if ctx.Err() != nil {
		return OpenRouterPilotReceipt{true, "indeterminate", "exchange_not_confirmed"}
	}
	if err != nil || !openRouterSmokeReply(data, policy, a.ReplyProvider, reserve) {
		return OpenRouterPilotReceipt{true, "rejected", "invalid_reply"}
	}
	return OpenRouterPilotReceipt{true, "verified_synthetic_reply", "contract_matched"}
}

func openRouterSmokeReply(data []byte, policy openRouterPurposePolicy, expectedProvider string, reserve int64) bool {
	reply := exactLocalObject(data, "model", "provider", "choices", "usage", "openrouter_metadata", "error")
	var choices []json.RawMessage
	if localJSONString(reply["model"]) != policy.model || localJSONString(reply["provider"]) != expectedProvider ||
		!openRouterRouteReported(reply["openrouter_metadata"], policy.model, expectedProvider) ||
		!localFieldEmpty(reply["error"], "") || json.Unmarshal(reply["choices"], &choices) != nil || len(choices) != 1 {
		return false
	}
	c := exactLocalObject(choices[0], "finish_reason", "message")
	m := exactLocalObject(c["message"], "role", "content", "tool_calls", "function_call", "refusal")
	if localJSONString(c["finish_reason"]) != "stop" || localJSONString(m["role"]) != "assistant" ||
		!localFieldEmpty(m["tool_calls"], "[]") || !localFieldEmpty(m["function_call"], "") || !localFieldEmpty(m["refusal"], "") {
		return false
	}
	content := localJSONString(m["content"])
	if len(content) > 64 {
		return false
	}
	output := exactLocalObject([]byte(content), "status")
	if len(output) != 1 || localJSONString(output["status"]) != "ready" {
		return false
	}
	u := exactLocalObject(reply["usage"], "prompt_tokens", "completion_tokens", "total_tokens", "cost", "is_byok")
	if raw := u["is_byok"]; raw != nil && string(raw) != "false" {
		return false
	}
	input, inErr := strconv.ParseInt(string(u["prompt_tokens"]), 10, 64)
	generated, outErr := strconv.ParseInt(string(u["completion_tokens"]), 10, 64)
	total, totalErr := strconv.ParseInt(string(u["total_tokens"]), 10, 64)
	return inErr == nil && outErr == nil && totalErr == nil &&
		input > 0 && input <= policy.inputTokens && generated > 0 && generated <= policy.outputTokens &&
		total == input+generated && openRouterCostWithinReserve(u["cost"], reserve)
}

// A documentary router receipt, not proof of a physical region or that an
// upstream fulfilled its privacy/billing pledge. Reject ambiguous reports.
func openRouterRouteReported(data json.RawMessage, model, provider string) bool {
	m := exactLocalObject(data, "requested", "attempt", "is_byok", "endpoints")
	if localJSONString(m["requested"]) != model || string(m["attempt"]) != "1" || string(m["is_byok"]) != "false" {
		return false
	}
	e := exactLocalObject(m["endpoints"], "total", "available")
	var eligible []json.RawMessage
	if string(e["total"]) != "1" || json.Unmarshal(e["available"], &eligible) != nil || len(eligible) != 1 {
		return false
	}
	p := exactLocalObject(eligible[0], "provider", "model", "selected")
	return string(p["selected"]) == "true" && localJSONString(p["provider"]) == provider &&
		localJSONString(p["model"]) == model
}

func openRouterCostWithinReserve(raw json.RawMessage, reserve int64) bool {
	// Bound digits and exponent before exact decimal parsing. A binary float
	// can round a slightly over-budget receipt down to the approved limit.
	if len(raw) > 48 || !openRouterCostNumber.Match(raw) || reserve <= 0 {
		return false
	}
	cost, ok := new(big.Rat).SetString(string(raw))
	return ok && cost.Cmp(big.NewRat(reserve, 1_000_000)) <= 0
}
