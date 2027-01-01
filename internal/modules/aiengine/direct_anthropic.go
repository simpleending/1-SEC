package aiengine

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	anthropicSyntheticModel      = "claude-haiku-5-5"
	anthropicSyntheticEndpoint   = "https://api.anthropic.com/v1/messages"
	anthropicSyntheticVersion    = "2026-10-21"
	anthropicSyntheticOutput     = 32
	anthropicSyntheticInput      = 768
	anthropicSyntheticDeadline   = 5 * time.Second
	anthropicSyntheticReplyLimit = 8192
)

var (
	errAnthropicSyntheticPrepare  = errors.New("direct Claude readiness request not prepared")
	anthropicSyntheticHeaderValue = regexp.MustCompile("^sk-ant-api03-[a-zA-Z0-9_-]{24,243}$")
)

const anthropicSyntheticBody = `{"model":"claude-haiku-5-5","max_tokens":32,"stream":false,"service_tier":"standard_only","thinking":{"type":"disabled"},"messages":[{"role":"user","content":"Return the synthetic status ready."}],"output_config":{"effort":"low","format":{"type":"json_schema","schema":{"type":"object","properties":{"status":{"type":"string","enum":["ready"]}},"required":["status"],"additionalProperties":false}}}}`

// prepareAnthropicSyntheticRequest returns the direct Messages wire request.
// It doesn't resolve keys, authorize any spend, call a model or register a
// route. An eventual host must supply the exact workspace-scoped credential
// only after separate signed Anthropic admission, not OpenRouter consent.
func prepareAnthropicSyntheticRequest(ctx context.Context, developerKey []byte) (*http.Request, error) {
	if ctx == nil || ctx.Err() != nil || len(developerKey) > 256 || !anthropicSyntheticHeaderValue.Match(developerKey) {
		return nil, errAnthropicSyntheticPrepare
	}
	deadline, ok := ctx.Deadline()
	if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > anthropicSyntheticDeadline {
		return nil, errAnthropicSyntheticPrepare
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, anthropicSyntheticEndpoint, strings.NewReader(anthropicSyntheticBody))
	if err != nil {
		return nil, errAnthropicSyntheticPrepare
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Anthropic-Version", anthropicSyntheticVersion)
	req.Header.Set("Authorization", "Bearer "+string(developerKey))
	return req, nil
}

// acceptAnthropicSyntheticReply consumes and closes one bounded reply. It
// emits neither model text, IDs, provider diagnostics nor billing data.
func acceptAnthropicSyntheticReply(ctx context.Context, res *http.Response) bool {
	if res == nil || res.Body == nil {
		return false
	}
	defer res.Body.Close()
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || media != "application/json" {
		return false
	}
	data, err := core.ReadBoundedResponse(res.Body, anthropicSyntheticReplyLimit)
	if err != nil || ctx.Err() != nil {
		return false
	}
	r := closedDirectProviderObject(data, "id", "type", "model", "role", "stop_reason", "stop_details", "stop_sequence",
		"content", "container", "diagnostics", "error", "usage")
	var blocks []json.RawMessage
	if localJSONString(r["type"]) != "message" || localJSONString(r["model"]) != anthropicSyntheticModel ||
		localJSONString(r["role"]) != "assistant" || localJSONString(r["stop_reason"]) != "end_turn" ||
		!localFieldEmpty(r["stop_details"], "") || !localFieldEmpty(r["stop_sequence"], "") ||
		!localFieldEmpty(r["container"], "") || !localFieldEmpty(r["diagnostics"], "") || !localFieldEmpty(r["error"], "") ||
		json.Unmarshal(r["content"], &blocks) != nil || len(blocks) != 1 {
		return false
	}
	block := closedDirectProviderObject(blocks[0], "type", "text", "citations")
	text := localJSONString(block["text"])
	if localJSONString(block["type"]) != "text" || !emptyDirectProviderJSON(block["citations"], "[]") || len(text) > 64 {
		return false
	}
	ready := exactLocalObject([]byte(text), "status")
	return len(ready) == 1 && localJSONString(ready["status"]) == "ready" && boundedAnthropicUsage(r["usage"], anthropicSyntheticInput, anthropicSyntheticOutput) && ctx.Err() == nil
}

func boundedAnthropicUsage(data json.RawMessage, most, mostOut int64) bool {
	usage := closedDirectProviderObject(data, "input_tokens", "output_tokens", "cache_read_input_tokens",
		"cache_creation_input_tokens", "cache_creation", "output_tokens_details", "server_tool_use",
		"service_tier", "speed", "inference_geo")
	in, inErr := strconv.ParseInt(string(usage["input_tokens"]), 10, 64)
	out, outErr := strconv.ParseInt(string(usage["output_tokens"]), 10, 64)
	if inErr != nil || outErr != nil || in < 1 || in > most ||
		out < 1 || out > mostOut {
		return false
	}
	for _, name := range []string{"cache_read_input_tokens", "cache_creation_input_tokens"} {
		if !localFieldEmpty(usage[name], "0") {
			return false
		}
	}
	for _, name := range []string{"service_tier", "speed"} {
		if !localFieldEmpty(usage[name], "\"standard\"") {
			return false
		}
	}
	return localFieldEmpty(usage["inference_geo"], `"global"`) &&
		zeroAnthropicSyntheticCounts(usage["cache_creation"], "ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens") &&
		zeroAnthropicSyntheticCounts(usage["output_tokens_details"], "thinking_tokens") &&
		zeroAnthropicSyntheticCounts(usage["server_tool_use"], "web_fetch_requests", "web_search_requests")
}

func zeroAnthropicSyntheticCounts(data json.RawMessage, fields ...string) bool {
	if localFieldEmpty(data, "") {
		return true
	}
	counters := closedDirectProviderObject(data, fields...)
	if len(counters) != len(fields) {
		return false
	}
	for _, field := range fields {
		if string(counters[field]) != "0" {
			return false
		}
	}
	return true
}
