package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	deepSeekDirectProvider   = "deepseek"
	deepSeekDirectAlias      = "deepseek-flash"
	deepSeekDirectEndpoint   = "https://api.deepseek.com/chat/completions"
	deepSeekDirectIntent     = "deepseek.direct.alias-synthetic.v1"
	deepSeekDirectDeadline   = 5 * time.Second
	deepSeekDirectInput      = 768
	deepSeekDirectOutput     = 32
	deepSeekDirectReplyLimit = 8192
	deepSeekDirectMaxMicros  = 20_000
)

var (
	errDeepSeekDirectSyntheticPrepare = errors.New("direct DeepSeek readiness request not prepared")
	deepSeekDirectHeaderValue         = regexp.MustCompile("^sk-[a-zA-Z0-9_-]{24,253}$")
)

// A private wire handoff, not an issuer or spend ledger. An eventual caller
// must derive it from its own trusted signed direct-provider review and durable
// reservation, never from UI flags, a post-response receipt or router consent.
type deepSeekDirectAdmission struct {
	providerID, intent                                        string
	retentionReviewed, dedicatedCapVerified                   bool
	oneUseReserved                                            bool
	approvedAt, expiresAt                                     time.Time
	authorizedMicros, reservedMicros, reviewedMaxChargeMicros int64
}

func (a deepSeekDirectAdmission) valid(now, deadline time.Time) bool {
	return a.providerID == deepSeekDirectProvider && a.intent == deepSeekDirectIntent &&
		a.retentionReviewed && a.dedicatedCapVerified && a.oneUseReserved &&
		!a.approvedAt.IsZero() && !now.Before(a.approvedAt) && now.Before(a.expiresAt) &&
		a.expiresAt.Sub(a.approvedAt) <= 15*time.Minute && deadline.After(now) && !deadline.After(a.expiresAt) &&
		deadline.Sub(now) <= deepSeekDirectDeadline && a.authorizedMicros > 0 &&
		a.authorizedMicros <= deepSeekDirectMaxMicros && a.reservedMicros == a.authorizedMicros &&
		a.reviewedMaxChargeMicros > 0 && a.reviewedMaxChargeMicros <= a.authorizedMicros
}

const deepSeekDirectBody = `{"model":"deepseek-flash","messages":[{"role":"user","content":"For this fictional connectivity check return JSON exactly: {\"status\":\"ready\"}."}],"thinking":{"type":"disabled"},"response_format":{"type":"json_object"},"max_tokens":32,"stream":false}`

// Only the closed selector calls this after signed manual opt-in, current
// retention review and a durably committed one-use reservation.
func prepareReservedDeepSeekDirect(ctx context.Context, a directProviderApproval, key []byte) (*http.Request, error) {
	p := a.Pin
	return prepareDeepSeekDirectSyntheticRequest(ctx, deepSeekDirectAdmission{
		providerID: p.Scope.Provider, intent: p.RouteID, retentionReviewed: p.RetentionReviewed,
		dedicatedCapVerified: p.IndependentBoundReviewed, oneUseReserved: true,
		approvedAt: time.Unix(a.IssuedUnix, 0), expiresAt: time.Unix(a.ExpiresUnix, 0),
		authorizedMicros: p.AuthorizedMicros, reservedMicros: p.ReservationMicros, reviewedMaxChargeMicros: p.ReviewedRequestMicros,
	}, key)
}

func validDeepSeekDirectKey(key []byte) bool {
	if len(key) > 256 || !deepSeekDirectHeaderValue.Match(key) {
		return false
	}
	// Reject recognizable credentials from other routes even if the holder
	// placed them in this slot. Header shape cannot prove actual account scope.
	for _, prefix := range []string{"sk-or-", "sk-ant-", "sk-proj-", "sk-svcacct-", "sk-admin-"} {
		if bytes.HasPrefix(key, []byte(prefix)) {
			return false
		}
	}
	return true
}

func matchDeepSeekDirectAlias(ctx context.Context, res *http.Response) bool {
	return inspectDeepSeekDirectSyntheticReply(ctx, res) == deepSeekDirectAliasReplyOnly
}

// Only the rolling-alias wire diagnostic is expressible here. The request
// requires a complete wire handoff. This code cannot prove its auth. No production
// caller, credential lookup, transport dispatch or fallback is registered.
func prepareDeepSeekDirectSyntheticRequest(ctx context.Context, admission deepSeekDirectAdmission, key []byte) (*http.Request, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errDeepSeekDirectSyntheticPrepare
	}
	deadline, ok := ctx.Deadline()
	if !ok || !admission.valid(time.Now(), deadline) || !validDeepSeekDirectKey(key) {
		return nil, errDeepSeekDirectSyntheticPrepare
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deepSeekDirectEndpoint, strings.NewReader(deepSeekDirectBody))
	if err != nil {
		return nil, errDeepSeekDirectSyntheticPrepare
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(key))
	return req, nil
}

type deepSeekDirectReply string

const (
	deepSeekDirectReplyRejected  deepSeekDirectReply = "reply_rejected"
	deepSeekDirectAliasReplyOnly deepSeekDirectReply = "alias_reply_only"
)

// DeepSeek's direct completion describes the rolling alias, not an exact
// release, and its backend fingerprint is not a model identity receipt.
func inspectDeepSeekDirectSyntheticReply(ctx context.Context, res *http.Response) deepSeekDirectReply {
	if res == nil || res.Body == nil {
		return deepSeekDirectReplyRejected
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if ctx == nil || ctx.Err() != nil || res.StatusCode != http.StatusOK || err != nil || media != "application/json" {
		return deepSeekDirectReplyRejected
	}
	data, err := core.ReadBoundedResponse(res.Body, deepSeekDirectReplyLimit)
	if err != nil || ctx.Err() != nil {
		return deepSeekDirectReplyRejected
	}
	r := closedDirectProviderObject(data, "id", "created", "object", "model", "system_fingerprint", "error", "choices", "usage")
	var choices []json.RawMessage
	if localJSONString(r["object"]) != "chat.completion" || localJSONString(r["model"]) != deepSeekDirectAlias ||
		!localFieldEmpty(r["error"], "") || json.Unmarshal(r["choices"], &choices) != nil || len(choices) != 1 {
		return deepSeekDirectReplyRejected
	}
	c := closedDirectProviderObject(choices[0], "index", "finish_reason", "logprobs", "message")
	m := closedDirectProviderObject(c["message"], "role", "content", "reasoning_content", "tool_calls", "function_call", "refusal",
		"server_tool_calls", "annotations", "title")
	if string(c["index"]) != "0" || localJSONString(c["finish_reason"]) != "stop" || !localFieldEmpty(c["logprobs"], "") ||
		localJSONString(m["role"]) != "assistant" || !localFieldEmpty(m["reasoning_content"], "\"\"") ||
		!emptyDirectProviderJSON(m["tool_calls"], "[]") || !emptyDirectProviderJSON(m["server_tool_calls"], "[]") ||
		!emptyDirectProviderJSON(m["annotations"], "[]") || !localFieldEmpty(m["title"], `""`) ||
		!localFieldEmpty(m["function_call"], "") || !localFieldEmpty(m["refusal"], "") {
		return deepSeekDirectReplyRejected
	}
	text := localJSONString(m["content"])
	if len(text) > 64 {
		return deepSeekDirectReplyRejected
	}
	content := exactLocalObject([]byte(text), "status")
	if len(content) != 1 || localJSONString(content["status"]) != "ready" ||
		!boundedDeepSeekDirectUsage(r["usage"], deepSeekDirectInput, deepSeekDirectOutput) || ctx.Err() != nil {
		return deepSeekDirectReplyRejected
	}
	return deepSeekDirectAliasReplyOnly
}

func boundedDeepSeekDirectUsage(data json.RawMessage, most, mostOut int64) bool {
	fields := []string{"prompt_tokens", "completion_tokens", "total_tokens", "prompt_cache_hit_tokens",
		"prompt_cache_miss_tokens", "prompt_tokens_details", "completion_tokens_details", "server_tool_use"}
	u := exactLocalObject(data, fields...)
	for name := range u {
		if !slices.Contains(fields, name) {
			return false
		}
	}
	in, inErr := strconv.ParseInt(string(u["prompt_tokens"]), 10, 64)
	out, outErr := strconv.ParseInt(string(u["completion_tokens"]), 10, 64)
	total, totalErr := strconv.ParseInt(string(u["total_tokens"]), 10, 64)
	hit, hitErr := strconv.ParseInt(string(u["prompt_cache_hit_tokens"]), 10, 64)
	miss, missErr := strconv.ParseInt(string(u["prompt_cache_miss_tokens"]), 10, 64)
	detail := exactLocalObject(u["prompt_tokens_details"], "cached_tokens")
	cached, cacheErr := strconv.ParseInt(string(detail["cached_tokens"]), 10, 64)
	if inErr != nil || outErr != nil || totalErr != nil || hitErr != nil || missErr != nil || cacheErr != nil ||
		in < 1 || in > most || out < 1 || out > mostOut || total != in+out ||
		hit < 0 || hit > in || miss != in-hit || len(detail) != 1 || cached != hit {
		return false
	}
	if raw := u["completion_tokens_details"]; !localFieldEmpty(raw, "") {
		detail = exactLocalObject(raw, "reasoning_tokens", "safety_tokens")
		if detail == nil {
			return false
		}
		for name, value := range detail {
			n, err := strconv.ParseInt(string(value), 10, 64)
			if err != nil || (name != "reasoning_tokens" && name != "safety_tokens") ||
				(name == "reasoning_tokens" && n != 0) || n < 0 || n > out {
				return false
			}
		}
	}
	if raw := u["server_tool_use"]; !localFieldEmpty(raw, "") {
		tools := exactLocalObject(raw, "tool_search", "tool_fetch", "tool_image_search")
		if tools == nil {
			return false
		}
		for name, count := range tools {
			if (name != "tool_search" && name != "tool_fetch" && name != "tool_image_search") || string(count) != "0" {
				return false
			}
		}
	}
	return true
}
