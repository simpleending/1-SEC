package aiengine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const directAdvisoryTimeout = 5 * time.Second
const directAdvisoryMetadataLimit = 128 << 10
const directAdvisoryReplyLimit = 8192

// DirectAdvisoryStatus never contains a key, upstream error, model output, or
// provider response. "model_listed" is not an inference or billing check.
type DirectAdvisoryStatus struct {
	State, Reason string
	ModelListed   bool
	ReplyVerified bool
	RollingAlias  bool
}

// DirectAdvisoryModelCheck is only the supported model intersected with this
// credential's metadata authorization. It says nothing about inference.
type DirectAdvisoryModelCheck struct {
	Purpose         DirectAdvisoryPurpose
	Provider, Model string
	Status          DirectAdvisoryStatus
}

// CheckManagedDirectModel runs an explicit read-only check in the dedicated
// Linux settings service. It has no usable binding in an ordinary shell and
// never accepts a key, destination, account ID, or model from CLI input.
func CheckManagedDirectModel(ctx context.Context, purpose DirectAdvisoryPurpose, provider string) DirectAdvisoryModelCheck {
	status := DirectAdvisoryStatus{State: "unavailable", Reason: "settings_scope_unavailable"}
	out := DirectAdvisoryModelCheck{Purpose: purpose, Status: status}
	profile, ok := directAdvisoryProfileFor(provider)
	if !ok || !validDirectAdvisoryPurpose(purpose) || ctx == nil || ctx.Err() != nil {
		return out
	}
	source := systemdDirectAdvisorySource(purpose, profile, true)
	if source == nil {
		return out
	}
	transport := newDirectAdvisoryClient(profile, nil)
	defer transport.CloseIdleConnections()
	scope := directAdvisoryConnection{profile: profile, source: source, client: transport}
	out.Status = scope.metadata(ctx)
	if out.Status.ModelListed {
		out.Provider, out.Model = profile.provider, profile.model
	}
	return out
}

type directAdvisoryConnection struct {
	profile directAdvisoryProfile
	source  OpenRouterCredentialSource
	client  *http.Client
}

func newDirectAdvisoryClient(profile directAdvisoryProfile, fixture http.RoundTripper) *http.Client {
	if fixture == nil {
		dialer := &net.Dialer{Timeout: directAdvisoryTimeout}
		fixture = &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != profile.origin+":443" {
					return nil, errors.New("unapproved direct provider destination")
				}
				return dialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig:   &tls.Config{ServerName: profile.origin, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 1,
			MaxResponseHeaderBytes: directAdvisoryReplyLimit,
		}
	}
	_, _, _, wait := profile.limits()
	return &http.Client{Transport: fixture, Timeout: wait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c directAdvisoryConnection) metadata(ctx context.Context) DirectAdvisoryStatus {
	if ctx == nil || ctx.Err() != nil || c.source == nil {
		return c.unavailable("credential_unavailable", false)
	}
	ctx, cancel := context.WithTimeout(ctx, directAdvisoryTimeout)
	defer cancel()
	key, err := c.source(ctx)
	defer clear(key)
	if err != nil || !c.profile.acceptKey(key) || ctx.Err() != nil {
		return c.unavailable("credential_unavailable", false)
	}
	return c.checkModel(ctx, key)
}

func (c directAdvisoryConnection) unavailable(reason string, modelListed bool) DirectAdvisoryStatus {
	return DirectAdvisoryStatus{State: "unavailable", Reason: reason, ModelListed: modelListed, RollingAlias: c.profile.alias}
}

func (c directAdvisoryConnection) checkModel(ctx context.Context, key []byte) DirectAdvisoryStatus {
	body, reason := c.exchange(ctx, key, false, nil)
	defer clear(body)
	if reason != "" {
		return c.unavailable(reason, false)
	}
	if envelope := exactLocalObject(body, "error"); envelope == nil || !localFieldEmpty(envelope["error"], "") {
		return c.unavailable("provider_reply_rejected", false)
	}
	if !matchDirectAdvisoryModel(c.profile, body) {
		return c.unavailable("model_not_listed", false)
	}
	return DirectAdvisoryStatus{State: "model_listed", Reason: "inference_not_tested", ModelListed: true, RollingAlias: c.profile.alias}
}

func matchDirectAdvisoryModel(p directAdvisoryProfile, body []byte) bool {
	switch p.provider {
	case "openai", "anthropic":
		m := exactLocalObject(body, "id", "object", "type", "error")
		nameField := "object"
		if p.provider == "anthropic" {
			nameField = "type"
		}
		return localJSONString(m["id"]) == p.model && localJSONString(m[nameField]) == "model" && localFieldEmpty(m["error"], "")
	case geminiDirectProvider:
		m := exactLocalObject(body, "name", "supportedGenerationMethods", "error")
		var methods []string
		return localJSONString(m["name"]) == "models/"+p.model && localFieldEmpty(m["error"], "") &&
			json.Unmarshal(m["supportedGenerationMethods"], &methods) == nil && slices.Contains(methods, "generateContent")
	case deepSeekDirectProvider:
		m := exactLocalObject(body, "object", "data", "error")
		var rows []json.RawMessage
		if localJSONString(m["object"]) != "list" || !localFieldEmpty(m["error"], "") ||
			json.Unmarshal(m["data"], &rows) != nil || len(rows) > 1024 {
			return false
		}
		matches := 0
		for _, row := range rows {
			entry := exactLocalObject(row, "id", "object")
			if localJSONString(entry["id"]) == p.model && localJSONString(entry["object"]) == "model" {
				matches++
			}
		}
		return matches == 1
	default:
		return false
	}
}

// review uses one current credential for both the metadata check and
// inference. The owner supplies a durable attempt reservation; any timeout,
// denied request, or invalid provider reply keeps that attempt consumed.
func (c directAdvisoryConnection) review(ctx context.Context, facts directAdvisoryInput,
	reserve func(context.Context) bool) (string, DirectAdvisoryStatus) {
	switch {
	case ctx == nil || ctx.Err() != nil || c.source == nil:
		return "", c.unavailable("credential_unavailable", false)
	case !validDirectAdvisoryInput(facts):
		return "", c.unavailable("event_not_admitted", false)
	case reserve == nil:
		return "", c.unavailable("attempt_limit_unavailable", false)
	}
	return c.ask(ctx, directAdvisoryRequest(c.profile, facts), reserve, signalFocus)
}

// ask sends one prepared request and returns what accept makes of the answer.
func (c directAdvisoryConnection) ask(ctx context.Context, body []byte, reserve func(context.Context) bool,
	accept func(string) string) (string, DirectAdvisoryStatus) {
	if len(body) == 0 {
		return "", c.unavailable("request_not_prepared", false)
	}
	_, _, _, wait := c.profile.limits()
	ctx, cancel := context.WithTimeout(ctx, directAdvisoryTimeout+wait)
	defer cancel()
	key, err := c.source(ctx)
	defer clear(key)
	if err == errAdvisoryCredentialReused {
		return "", c.unavailable("credential_assigned_to_other_purpose", false)
	}
	if err != nil || !c.profile.acceptKey(key) || ctx.Err() != nil {
		return "", c.unavailable("credential_unavailable", false)
	}
	status := c.checkModel(ctx, key)
	if !status.ModelListed {
		return "", status
	}
	if ctx.Err() != nil {
		return "", c.unavailable("provider_unavailable", true)
	}
	if !reserve(ctx) || ctx.Err() != nil {
		return "", c.unavailable("attempt_limit_unavailable_or_exhausted", true)
	}
	reply, reason := c.exchange(ctx, key, true, body)
	defer clear(reply)
	if reason != "" {
		return "", c.unavailable(reason, true)
	}
	focus := directBoundedReply(c.profile, reply, accept)
	if focus == "" || ctx.Err() != nil {
		return "", c.unavailable("advisory_reply_rejected", true)
	}
	return focus, DirectAdvisoryStatus{State: "verified_advisory_reply", Reason: "bounded_reply_accepted", ModelListed: true, ReplyVerified: true, RollingAlias: c.profile.alias}
}

func (c directAdvisoryConnection) exchange(ctx context.Context, key []byte, infer bool, data []byte) ([]byte, string) {
	method, endpoint, limit := http.MethodGet, c.profile.lookup, int64(directAdvisoryMetadataLimit)
	if infer {
		request, reply, _, _ := c.profile.limits()
		if len(data) == 0 || len(data) > request {
			return nil, "request_not_prepared"
		}
		method, endpoint, limit = http.MethodPost, c.profile.inference, int64(reply)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil || ctx.Err() != nil {
		return nil, "request_not_prepared"
	}
	req.Close = true
	if infer {
		req.Body = io.NopCloser(bytes.NewReader(data))
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	credential := string(key)
	if c.profile.credentialHeader == "Authorization" {
		credential = "Bearer " + credential
	}
	req.Header.Set(c.profile.credentialHeader, credential)
	defer req.Header.Del(c.profile.credentialHeader)
	if version := c.profile.apiVersion; version != "" {
		req.Header.Set("anthropic-version", version)
	}
	res, err := c.client.Do(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return nil, "provider_unavailable"
	}
	defer res.Body.Close()
	if reason := advisoryHTTPReason(res.StatusCode); reason != "" {
		return nil, reason
	}
	m, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || m != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return nil, "provider_reply_rejected"
	}
	b, err := core.ReadBoundedResponse(res.Body, limit)
	if err != nil || ctx.Err() != nil {
		clear(b)
		return nil, "provider_reply_rejected"
	}
	return b, ""
}

type directAdvisoryInput struct {
	Purpose DirectAdvisoryPurpose `json:"purpose"`
	Facts   []localAdvisoryFact   `json:"facts"`
}

func validDirectAdvisoryInput(input directAdvisoryInput) bool {
	if !validDirectAdvisoryPurpose(input.Purpose) || len(input.Facts) == 0 || len(input.Facts) > 3 ||
		(input.Purpose == DirectAdvisoryTriage && len(input.Facts) != 1) ||
		(input.Purpose == DirectAdvisoryDeep && len(input.Facts) < 2) {
		return false
	}
	schemas := core.EventSchemaMap()
	for _, f := range input.Facts {
		schema, ok := schemas[f.Type]
		if !ok || schema.Category != f.Category || !openRouterAdvisorySeverity(f.Severity) {
			return false
		}
	}
	return true
}

const directAdvisoryPrompt = "Review only the summarized registered signals for the indicated purpose. Return one JSON object with review_focus set to check_identity_scope, check_source_coverage, check_change_context, or insufficient_evidence. Do not infer a confirmed incident or assign an action."
const directAdvisoryJSONSchema = `{"type":"object","properties":{"review_focus":{"type":"string","enum":["check_identity_scope","check_source_coverage","check_change_context","insufficient_evidence"]}},"required":["review_focus"],"additionalProperties":false}`

func directAdvisoryRequest(p directAdvisoryProfile, input directAdvisoryInput) []byte {
	// The only incident data are purpose and independently validated canonical
	// schema facts. These provider payloads have no user prompt, ids or tools.
	facts, err := json.Marshal(input)
	if err != nil || len(facts) > 512 {
		return nil
	}
	return directBoundedBody(p, "", directAdvisoryPrompt+"\n"+string(facts), directAdvisoryJSONSchema)
}

// directBoundedBody keeps a system text, if there is one, apart from the prompt.
func directBoundedBody(p directAdvisoryProfile, system, prompt, schema string) []byte {
	var body map[string]any
	_, output := p.tokens()
	switch p.provider {
	case "openai":
		body = map[string]any{
			"model": p.model, "input": prompt, "store": false, "stream": false, "background": false,
			"max_output_tokens": output, "service_tier": "default", "reasoning": map[string]any{"effort": "none"},
			"tools": []string{}, "tool_choice": "none", "parallel_tool_calls": false, "truncation": "disabled",
			"prompt_cache_options": map[string]any{"mode": "explicit"},
			"text":                 map[string]any{"format": map[string]any{"type": "json_schema", "name": "one_sec_advisory", "strict": true, "schema": json.RawMessage(schema)}},
		}
	case "anthropic":
		body = map[string]any{
			"model": p.model, "max_tokens": output, "stream": false, "service_tier": "standard_only",
			"thinking":      map[string]any{"type": "disabled"},
			"messages":      []map[string]string{{"role": "user", "content": prompt}},
			"output_config": map[string]any{"effort": "low", "format": map[string]any{"type": "json_schema", "schema": json.RawMessage(schema)}},
		}
	case geminiDirectProvider:
		body = map[string]any{
			"contents":    []map[string]any{{"role": "user", "parts": []map[string]string{{"text": prompt}}}},
			"serviceTier": "standard", "store": false,
			"generationConfig": map[string]any{"candidateCount": 1, "maxOutputTokens": output,
				"responseMimeType": "application/json", "responseJsonSchema": json.RawMessage(schema),
				"thinkingConfig": map[string]any{"thinkingLevel": "LOW", "includeThoughts": false}},
		}
	case deepSeekDirectProvider:
		body = map[string]any{
			"model": p.model, "messages": []map[string]string{{"role": "user", "content": prompt}},
			"thinking": map[string]string{"type": "disabled"}, "response_format": map[string]string{"type": "json_object"},
			"max_tokens": output, "stream": false,
		}
	default:
		return nil
	}
	if system != "" {
		chat := func(role string) []map[string]string {
			return []map[string]string{{"role": role, "content": system}, {"role": "user", "content": prompt}}
		}
		switch p.provider {
		case "openai":
			body["input"] = chat("developer")
		case "anthropic":
			body["system"] = system
		case geminiDirectProvider:
			body["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": system}}}
		case deepSeekDirectProvider:
			body["messages"] = chat("system")
		}
	}
	b, err := json.Marshal(body)
	if request, _, _, _ := p.limits(); err != nil || len(b) > request {
		return nil
	}
	return b
}

func directBoundedReply(p directAdvisoryProfile, data []byte, accept func(string) string) string {
	var text string
	in, out := p.tokens()
	switch p.provider {
	case "openai":
		m := exactLocalObject(data, "model", "object", "status", "store", "output", "error", "incomplete_details", "tools", "tool_usage", "usage",
			"background", "previous_response_id", "conversation", "service_tier", "max_output_tokens", "parallel_tool_calls", "truncation",
			"max_tool_calls", "metadata", "instructions", "access_programs", "prompt", "prompt_cache_key", "prompt_cache_options",
			"prompt_cache_diagnostics", "moderation", "safety_identifier", "user", "reasoning")
		if localJSONString(m["model"]) != p.model || localJSONString(m["object"]) != "response" ||
			localJSONString(m["status"]) != "completed" || string(m["store"]) != "false" || !openAIMode(m, out) ||
			localJSONString(m["service_tier"]) != "default" || !localFieldEmpty(m["background"], "false") ||
			!localFieldEmpty(m["previous_response_id"], "") || !localFieldEmpty(m["conversation"], "") ||
			!localFieldEmpty(m["error"], "") || !localFieldEmpty(m["incomplete_details"], "") ||
			!emptyDirectProviderJSON(m["tools"], "[]") || !emptyOpenAISyntheticToolUsage(m["tool_usage"]) ||
			!boundedOpenAIUsage(m["usage"], in, out) {
			return ""
		}
		msg := directAdvisorySingle(m["output"], "type", "role", "status", "content", "phase")
		if localJSONString(msg["type"]) != "message" || localJSONString(msg["role"]) != "assistant" ||
			localJSONString(msg["status"]) != "completed" || !localFieldEmpty(msg["phase"], "\"final_answer\"") {
			return ""
		}
		b := directAdvisorySingle(msg["content"], "type", "text", "annotations", "logprobs")
		if localJSONString(b["type"]) != "output_text" || !emptyDirectProviderJSON(b["annotations"], "[]") ||
			!emptyDirectProviderJSON(b["logprobs"], "[]") {
			return ""
		}
		text = localJSONString(b["text"])
	case "anthropic":
		m := exactLocalObject(data, "model", "type", "role", "stop_reason", "content", "error", "usage", "container",
			"stop_details", "stop_sequence", "diagnostics")
		if localJSONString(m["model"]) != p.model || localJSONString(m["type"]) != "message" ||
			localJSONString(m["role"]) != "assistant" || localJSONString(m["stop_reason"]) != "end_turn" ||
			!localFieldEmpty(m["error"], "") || !localFieldEmpty(m["container"], "") || !localFieldEmpty(m["stop_details"], "") ||
			!localFieldEmpty(m["stop_sequence"], "") || !localFieldEmpty(m["diagnostics"], "") || !boundedAnthropicUsage(m["usage"], in, out) {
			return ""
		}
		b := directAdvisorySingle(m["content"], "type", "text", "citations")
		if localJSONString(b["type"]) != "text" || !emptyDirectProviderJSON(b["citations"], "[]") {
			return ""
		}
		text = localJSONString(b["text"])
	case geminiDirectProvider:
		m := exactLocalObject(data, "modelVersion", "error", "candidates", "usageMetadata", "promptFeedback", "continuationToken", "store", "serviceTier")
		if localJSONString(m["modelVersion"]) != p.model || localJSONString(m["serviceTier"]) != "standard" || !localFieldEmpty(m["error"], "") ||
			!localFieldEmpty(m["continuationToken"], "") || !localFieldEmpty(m["store"], "false") ||
			!clearGeminiDirectPromptFeedback(m["promptFeedback"]) || !boundedGeminiDirectUsage(m["usageMetadata"], in, out, p.long != nil) {
			return ""
		}
		c := directAdvisorySingle(m["candidates"], "finishReason", "content", "safetyRatings")
		if localJSONString(c["finishReason"]) != "STOP" || !clearGeminiDirectSafetyRatings(c["safetyRatings"]) {
			return ""
		}
		msg := exactLocalObject(c["content"], "role", "parts")
		if localJSONString(msg["role"]) != "model" {
			return ""
		}
		b := directAdvisorySingle(msg["parts"], "text", "thought", "thoughtSignature")
		if !localFieldEmpty(b["thought"], "false") || (!localFieldEmpty(b["thoughtSignature"], "") && localJSONString(b["thoughtSignature"]) == "") {
			return ""
		}
		for name := range b {
			if name != "text" && name != "thought" && name != "thoughtSignature" {
				return ""
			}
		}
		text = localJSONString(b["text"])
	case deepSeekDirectProvider:
		m := exactLocalObject(data, "model", "object", "error", "choices", "usage")
		if localJSONString(m["model"]) != p.model || localJSONString(m["object"]) != "chat.completion" ||
			!localFieldEmpty(m["error"], "") || !boundedDeepSeekDirectUsage(m["usage"], in, out) {
			return ""
		}
		c := directAdvisorySingle(m["choices"], "finish_reason", "message")
		if localJSONString(c["finish_reason"]) != "stop" {
			return ""
		}
		b := exactLocalObject(c["message"], "role", "content", "tool_calls", "server_tool_calls", "reasoning_content", "function_call", "refusal")
		if localJSONString(b["role"]) != "assistant" || !emptyDirectProviderJSON(b["tool_calls"], "[]") ||
			!emptyDirectProviderJSON(b["server_tool_calls"], "[]") || !localFieldEmpty(b["reasoning_content"], `""`) ||
			!localFieldEmpty(b["function_call"], "") || !localFieldEmpty(b["refusal"], "") {
			return ""
		}
		text = localJSONString(b["content"])
	}
	if _, _, most, _ := p.limits(); len(text) > most {
		return ""
	}
	return accept(text)
}

func signalFocus(text string) string {
	value := exactLocalObject([]byte(strings.TrimSpace(text)), "review_focus")
	if len(value) != 1 {
		return ""
	}
	switch focus := localJSONString(value["review_focus"]); focus {
	case "check_identity_scope", "check_source_coverage", "check_change_context", "insufficient_evidence":
		return focus
	default:
		return ""
	}
}

func directAdvisorySingle(data []byte, fields ...string) map[string]json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(data, &rows) != nil || len(rows) != 1 {
		return nil
	}
	return exactLocalObject(rows[0], fields...)
}
