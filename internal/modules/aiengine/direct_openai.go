package aiengine

import (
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
	openAISyntheticModel      = "gpt-6-luna"
	openAISyntheticEndpoint   = "https://api.openai.com/v1/responses"
	openAISyntheticDeadline   = 5 * time.Second
	openAISyntheticInput      = 768
	openAISyntheticOutput     = 32
	openAISyntheticReplyLimit = 8192
)

var (
	errOpenAISyntheticPrepare  = errors.New("direct OpenAI readiness request not prepared")
	openAISyntheticHeaderValue = regexp.MustCompile("^sk-proj-[a-zA-Z0-9_-]{24,248}$")
)

const openAISyntheticBody = `{"model":"gpt-6-luna","input":"Return the synthetic status ready.","store":false,"stream":false,"background":false,"max_output_tokens":32,"service_tier":"default","reasoning":{"effort":"none"},"tools":[],"tool_choice":"none","parallel_tool_calls":false,"truncation":"disabled","prompt_cache_options":{"mode":"explicit"},"text":{"format":{"type":"json_schema","name":"one_sec_synthetic_smoke","strict":true,"schema":{"type":"object","properties":{"status":{"type":"string","enum":["ready"]}},"required":["status"],"additionalProperties":false}}}}`

// prepareOpenAISyntheticRequest constructs one fixed Responses API request.
// The caller must have already admitted this provider and project separately.
// It cannot look up a key, authorize spend or initiate a request on its own.
func prepareOpenAISyntheticRequest(ctx context.Context, projectKey []byte) (*http.Request, error) {
	if ctx == nil || ctx.Err() != nil || len(projectKey) > 256 || !openAISyntheticHeaderValue.Match(projectKey) {
		return nil, errOpenAISyntheticPrepare
	}
	deadline, ok := ctx.Deadline()
	if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > openAISyntheticDeadline {
		return nil, errOpenAISyntheticPrepare
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openAISyntheticEndpoint, strings.NewReader(openAISyntheticBody))
	if err != nil {
		return nil, errOpenAISyntheticPrepare
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(projectKey))
	return req, nil
}

// acceptOpenAISyntheticReply closes the supplied bounded response. Even
// successful input is reduced to a boolean. Nothing in the body is returned,
// logged, stored, treated as an instruction, or copied into another request.
func acceptOpenAISyntheticReply(ctx context.Context, res *http.Response) bool {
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
	data, err := core.ReadBoundedResponse(res.Body, openAISyntheticReplyLimit)
	if err != nil || ctx.Err() != nil {
		return false
	}
	r := closedDirectProviderObject(data, "id", "object", "created_at", "completed_at", "status", "model", "store",
		"background", "previous_response_id", "conversation", "error", "incomplete_details", "service_tier",
		"tools", "tool_choice", "tool_usage", "output", "usage", "parallel_tool_calls", "truncation",
		"instructions", "access_programs", "reasoning", "text", "max_output_tokens", "max_tool_calls",
		"metadata", "temperature", "top_p", "top_logprobs", "user", "safety_identifier", "moderation", "prompt",
		"prompt_cache_key", "prompt_cache_options", "prompt_cache_retention", "prompt_cache_diagnostics")
	var items, tools []json.RawMessage
	if !openAIMode(r, openAISyntheticOutput) || localJSONString(r["object"]) != "response" || localJSONString(r["status"]) != "completed" ||
		localJSONString(r["model"]) != openAISyntheticModel || string(r["store"]) != "false" ||
		localJSONString(r["service_tier"]) != "default" || !localFieldEmpty(r["background"], "false") ||
		!localFieldEmpty(r["previous_response_id"], "") || !localFieldEmpty(r["conversation"], "") ||
		!localFieldEmpty(r["error"], "") || !localFieldEmpty(r["incomplete_details"], "") ||
		!localFieldEmpty(r["tool_choice"], "\"none\"") || !emptyOpenAISyntheticToolUsage(r["tool_usage"]) ||
		json.Unmarshal(r["tools"], &tools) != nil || tools == nil || len(tools) != 0 ||
		json.Unmarshal(r["output"], &items) != nil || len(items) != 1 {
		return false
	}
	item := closedDirectProviderObject(items[0], "id", "type", "role", "status", "phase", "content")
	var blocks []json.RawMessage
	if localJSONString(item["type"]) != "message" || localJSONString(item["role"]) != "assistant" ||
		localJSONString(item["status"]) != "completed" || !localFieldEmpty(item["phase"], "\"final_answer\"") ||
		json.Unmarshal(item["content"], &blocks) != nil || len(blocks) != 1 {
		return false
	}
	block := closedDirectProviderObject(blocks[0], "type", "text", "annotations", "logprobs")
	text := localJSONString(block["text"])
	if localJSONString(block["type"]) != "output_text" || !emptyDirectProviderJSON(block["annotations"], "[]") ||
		!emptyDirectProviderJSON(block["logprobs"], "[]") || len(text) > 64 {
		return false
	}
	ready := exactLocalObject([]byte(text), "status")
	return len(ready) == 1 && localJSONString(ready["status"]) == "ready" && boundedOpenAIUsage(r["usage"], openAISyntheticInput, openAISyntheticOutput) && ctx.Err() == nil
}

func boundedOpenAIUsage(data json.RawMessage, most, mostOut int64) bool {
	usage := exactLocalObject(data, "input_tokens", "output_tokens", "total_tokens", "input_tokens_details", "output_tokens_details")
	if len(usage) != 5 {
		return false
	}
	in, inErr := strconv.ParseInt(string(usage["input_tokens"]), 10, 64)
	out, outErr := strconv.ParseInt(string(usage["output_tokens"]), 10, 64)
	total, totalErr := strconv.ParseInt(string(usage["total_tokens"]), 10, 64)
	if inErr != nil || outErr != nil || totalErr != nil || in < 1 || in > most ||
		out < 1 || out > mostOut || total != in+out {
		return false
	}
	inputFields := []string{"cached_tokens", "cache_write_tokens", "cache_write_tokens_details"}
	inputDetails := exactLocalObject(usage["input_tokens_details"], inputFields...)
	for key := range inputDetails {
		if !slices.Contains(inputFields, key) {
			return false
		}
	}
	outputDetails := exactLocalObject(usage["output_tokens_details"], "reasoning_tokens")
	if string(inputDetails["cached_tokens"]) != "0" || !localFieldEmpty(inputDetails["cache_write_tokens"], "0") ||
		len(outputDetails) != 1 || string(outputDetails["reasoning_tokens"]) != "0" {
		return false
	}
	writeDetails := inputDetails["cache_write_tokens_details"]
	if localFieldEmpty(writeDetails, "") {
		return true
	}
	cache := exactLocalObject(writeDetails, "ttl_12h_tokens", "ttl_30m_tokens")
	return len(cache) == 2 && string(cache["ttl_12h_tokens"]) == "0" && string(cache["ttl_30m_tokens"]) == "0"
}

func openAIMode(r map[string]json.RawMessage, output int64) bool {
	if !localFieldEmpty(r["parallel_tool_calls"], "false") || !localFieldEmpty(r["truncation"], `"disabled"`) ||
		!localFieldEmpty(r["max_output_tokens"], strconv.FormatInt(output, 10)) || !localFieldEmpty(r["max_tool_calls"], "0") ||
		!emptyDirectProviderJSON(r["metadata"], "{}") {
		return false
	}
	for _, field := range []string{"instructions", "access_programs", "prompt", "prompt_cache_key",
		"prompt_cache_diagnostics", "moderation", "safety_identifier", "user"} {
		if !localFieldEmpty(r[field], "") {
			return false
		}
	}
	if !localFieldEmpty(r["reasoning"], "") {
		m := closedDirectProviderObject(r["reasoning"], "effort", "summary", "generate_summary", "context", "mode", "experimental")
		if m == nil || !localFieldEmpty(m["effort"], `"none"`) || !localFieldEmpty(m["summary"], "") ||
			!localFieldEmpty(m["generate_summary"], "") || !localFieldEmpty(m["experimental"], "") ||
			!localFieldEmpty(m["context"], `"current_turn"`) || !localFieldEmpty(m["mode"], `"standard"`) {
			return false
		}
	}
	if !localFieldEmpty(r["prompt_cache_options"], "") {
		m := closedDirectProviderObject(r["prompt_cache_options"], "mode", "ttl", "comparison_response_id")
		if localJSONString(m["mode"]) != "explicit" || !localFieldEmpty(m["comparison_response_id"], "") {
			return false
		}
	}
	return true
}

// The provider may echo zero summaries for unsupported tools even when none
// were supplied. Reject unreviewed or nonzero billable fields, including
// nested counters, without emitting the provider's body.
func emptyOpenAISyntheticToolUsage(raw json.RawMessage) bool {
	if localFieldEmpty(raw, "") {
		return true
	}
	tools := closedDirectProviderObject(raw, "web_search", "image_gen")
	if tools == nil {
		return false
	}
	if search := tools["web_search"]; !localFieldEmpty(search, "") {
		counters := closedDirectProviderObject(search, "num_requests")
		if len(counters) != 1 || string(counters["num_requests"]) != "0" {
			return false
		}
	}
	if image := tools["image_gen"]; !localFieldEmpty(image, "") {
		counters := closedDirectProviderObject(image, "input_tokens", "output_tokens", "total_tokens", "cached_tokens",
			"input_tokens_details", "output_tokens_details", "cached_tokens_details")
		if counters == nil || string(counters["input_tokens"]) != "0" || string(counters["output_tokens"]) != "0" ||
			string(counters["total_tokens"]) != "0" || !localFieldEmpty(counters["cached_tokens"], "0") {
			return false
		}
		for _, field := range []string{"input_tokens_details", "output_tokens_details", "cached_tokens_details"} {
			if localFieldEmpty(counters[field], "") {
				continue
			}
			first, second := "image_tokens", "text_tokens"
			if field == "cached_tokens_details" {
				first, second = "cached_image_tokens", "cached_text_tokens"
			}
			detail := closedDirectProviderObject(counters[field], first, second)
			if len(detail) != 2 || string(detail[first]) != "0" || string(detail[second]) != "0" {
				return false
			}
		}
	}
	return true
}
