package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	legacyGeminiSelector = "legacy_gemini"
	legacyGeminiBase     = "https://generativelanguage.googleapis.com/v1beta/models"
	legacyGeminiTriage   = "gemini-flash-lite-latest"
	legacyGeminiDeep     = "gemini-flash-latest"
	legacyGeminiDeadline = 30 * time.Second
)

var (
	legacyGeminiModel = regexp.MustCompile(`^gemini-[a-z0-9][a-z0-9._-]{0,79}$`)
	legacyGeminiEnv   = [...]string{"GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GEMINI_API_KEY_4"}
)

func validateLegacyGeminiSettings(settings map[string]any) error {
	if raw, exists := settings["api_base_url"]; exists {
		if base, ok := raw.(string); !ok || base != legacyGeminiBase {
			return errors.New("legacy Gemini uses only the official HTTPS GenerateContent endpoint; remove the api_base_url override")
		}
	}
	if raw, exists := settings["gemini_api_key"]; exists {
		if key, ok := raw.(string); !ok || strings.TrimSpace(key) == "" {
			return errors.New("gemini_api_key must contain a single nonempty credential")
		}
	}
	if raw, exists := settings["gemini_api_keys"]; exists {
		switch keys := raw.(type) {
		case []string:
			for _, key := range keys {
				if strings.TrimSpace(key) == "" {
					return errors.New("gemini_api_keys must contain only nonempty credentials")
				}
			}
		case []any:
			for _, rawKey := range keys {
				if key, ok := rawKey.(string); !ok || strings.TrimSpace(key) == "" {
					return errors.New("gemini_api_keys must contain only nonempty credentials")
				}
			}
		default:
			return errors.New("gemini_api_keys must be a list; migrate to one gemini_api_key")
		}
	}
	for _, field := range []string{"triage_model", "deep_model"} {
		if raw, exists := settings[field]; exists {
			model, ok := raw.(string)
			if !ok || !legacyGeminiModel.MatchString(model) {
				return errors.New("legacy Gemini requires explicit Gemini model IDs for triage_model and deep_model")
			}
		}
	}
	return nil
}

func legacyGeminiKeyConfigured(settings map[string]any) bool {
	if settings["gemini_api_key"] != nil || settings["gemini_api_keys"] != nil {
		return true
	}
	for _, name := range legacyGeminiEnv {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

func loadLegacyGeminiKey(settings map[string]any) (string, error) {
	keys := collectAPIKeys(settings)
	if len(keys) != 1 || !validGeminiDirectKey([]byte(keys[0])) {
		return "", errors.New("legacy Gemini inactive; keep one valid key for one reviewed Google project and remove other configured Gemini keys")
	}
	return keys[0], nil
}

// LegacyGeminiPreflight reports local configuration only, not provider access.
func LegacyGeminiPreflight(settings map[string]any) (string, error) {
	if enabled, _ := settings[legacyGeminiSelector].(bool); !enabled {
		if legacyGeminiKeyConfigured(settings) {
			return "Legacy Gemini keys are inactive; review external metadata sharing and set legacy_gemini: true to opt in", nil
		}
		return "AI advisory not selected; deterministic rules remain active", nil
	}
	if _, err := loadLegacyGeminiKey(settings); err != nil {
		return "", err
	}
	return "Legacy Gemini opted in with a single project credential; no provider request was made", nil
}

func legacyGeminiEndpoint(model string) string {
	return legacyGeminiBase + "/" + model + ":generateContent"
}

func newLegacyGeminiHTTPClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, MaxConnsPerHost: 1, MaxResponseHeaderBytes: 16 << 10},
		Timeout:       legacyGeminiDeadline,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type legacyGeminiStatus string

func (s legacyGeminiStatus) Error() string { return "legacy Gemini: " + string(s) }

const (
	legacyGeminiInactive   legacyGeminiStatus = "route_unavailable"
	legacyGeminiBadRequest legacyGeminiStatus = "request_not_prepared"
	legacyGeminiBusy       legacyGeminiStatus = "project_request_in_flight"
	legacyGeminiCooldown   legacyGeminiStatus = "project_cooldown"
	legacyGeminiBlocked    legacyGeminiStatus = "project_requires_review"
	legacyGeminiRate       legacyGeminiStatus = "project_rate_limited"
	legacyGeminiAuth       legacyGeminiStatus = "credential_rejected"
	legacyGeminiBilling    legacyGeminiStatus = "project_billing_unavailable"
	legacyGeminiConfig     legacyGeminiStatus = "provider_configuration_rejected"
	legacyGeminiRemote     legacyGeminiStatus = "provider_unavailable"
	legacyGeminiCancelled  legacyGeminiStatus = "request_cancelled"
	legacyGeminiBadReply   legacyGeminiStatus = "provider_reply_invalid"
)

// Both purposes share one admitted credential and project hold.
type legacyGeminiProject struct {
	mu          sync.Mutex
	retryAt     time.Time
	inFlight    bool
	needsReview bool
	limit       int // requests in one hour; 0 means no limit
	hour        time.Time
	used        int
}

const legacyGeminiHourly = 120

// ready returns when the next request may start.
func (p *legacyGeminiProject) ready(now time.Time) time.Time {
	at := p.retryAt
	if next := p.hour.Add(time.Hour); p.limit > 0 && p.used >= p.limit && now.Before(next) && next.After(at) {
		at = next
	}
	return at
}

// wait returns false when ctx ends. A project that needs review does not wait:
// its queue empties and nothing is sent.
func (p *legacyGeminiProject) wait(ctx context.Context) bool {
	for {
		now := time.Now()
		p.mu.Lock()
		at, blocked := p.ready(now), p.needsReview
		p.mu.Unlock()
		if blocked || !now.Before(at) {
			return ctx.Err() == nil
		}
		timer := time.NewTimer(at.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

func (p *legacyGeminiProject) begin(now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.needsReview:
		return legacyGeminiBlocked
	case now.Before(p.ready(now)):
		return legacyGeminiCooldown
	case p.inFlight:
		return legacyGeminiBusy
	default:
		p.inFlight = true
		if now.Sub(p.hour) >= time.Hour {
			p.hour, p.used = now, 0
		}
		p.used++
		return nil
	}
}

func (p *legacyGeminiProject) finish(retryAt time.Time, needsReview bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inFlight = false
	p.retryAt = retryAt
	p.needsReview = needsReview
}

type legacyGeminiRPCError struct {
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Details []struct {
		Type  string `json:"@type"`
		Delay string `json:"retryDelay"`
	} `json:"details"`
}

func legacyGeminiDelay(now time.Time, h http.Header, upstream *legacyGeminiRPCError, minimum time.Duration) time.Duration {
	delay := minimum
	if value := h.Get("Retry-After"); value != "" {
		if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
			if seconds > uint64(math.MaxInt64/int64(time.Second)) {
				delay = time.Duration(math.MaxInt64)
			} else {
				delay = max(delay, time.Duration(seconds)*time.Second)
			}
		} else if when, err := http.ParseTime(value); err == nil {
			delay = max(delay, when.Sub(now))
		}
	}
	if upstream != nil {
		for _, detail := range upstream.Details {
			if detail.Type == "type.googleapis.com/google.rpc.RetryInfo" {
				if d, err := time.ParseDuration(detail.Delay); err == nil {
					delay = max(delay, d)
				}
			}
		}
	}
	return delay
}

func legacyGeminiFailure(status int, h http.Header, rpc *legacyGeminiRPCError, now time.Time) (legacyGeminiStatus, time.Time, bool) {
	if status == http.StatusOK && rpc != nil {
		status = rpc.Code
		if status == 0 && rpc.Status == "RESOURCE_EXHAUSTED" {
			status = http.StatusTooManyRequests
		}
	}
	switch {
	case status == http.StatusTooManyRequests:
		return legacyGeminiRate, now.Add(legacyGeminiDelay(now, h, rpc, time.Minute)), false
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return legacyGeminiAuth, time.Time{}, true
	case status == http.StatusPaymentRequired:
		return legacyGeminiBilling, time.Time{}, true
	case status == http.StatusBadRequest || status == http.StatusNotFound:
		return legacyGeminiConfig, time.Time{}, true
	case status >= 500:
		return legacyGeminiRemote, now.Add(legacyGeminiDelay(now, h, rpc, 30*time.Second)), false
	default:
		return legacyGeminiRemote, time.Time{}, false
	}
}

const (
	legacyGeminiTriageSchema = `{"type":"object","properties":{"score":{"type":"number","minimum":0,"maximum":1},"category":{"type":"string"},"is_false_positive":{"type":"boolean"}},"required":["score","category","is_false_positive"]}`
	legacyGeminiDeepSchema   = `{"type":"object","properties":{"threat_level":{"type":"number","minimum":0,"maximum":1},"classification":{"type":"string"},"summary":{"type":"string"},"attack_chain":{"type":"string"},"recommendations":{"type":"array","items":{"type":"string"}}},"required":["threat_level","classification","summary","attack_chain","recommendations"]}`
)

type geminiRequest struct {
	Contents         []geminiContent `json:"contents"`
	Store            bool            `json:"store"`
	GenerationConfig map[string]any  `json:"generationConfig"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought,omitempty"`
}

type geminiResponse struct {
	Candidates []struct {
		Content      geminiContent `json:"content"`
		FinishReason string        `json:"finishReason"`
	} `json:"candidates"`
	Error          *legacyGeminiRPCError `json:"error,omitempty"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
}

func (e *Engine) callGemini(model, prompt string, maxTokens int, schema string) (string, error) {
	if e.legacyKey == "" || e.ctx == nil {
		return "", legacyGeminiInactive
	}
	if !legacyGeminiModel.MatchString(model) || (model != e.triageModel && model != e.deepModel) {
		return "", legacyGeminiBadRequest
	}
	if e.ctx.Err() != nil {
		return "", legacyGeminiCancelled
	}
	if err := e.legacyProject.begin(time.Now()); err != nil {
		return "", err
	}
	var retryAt time.Time
	var needsReview bool
	defer func() { e.legacyProject.finish(retryAt, needsReview) }()
	data, err := json.Marshal(geminiRequest{
		Contents: []geminiContent{{Role: "user", Parts: []geminiPart{{Text: prompt}}}},
		GenerationConfig: map[string]any{
			"maxOutputTokens": maxTokens, "candidateCount": 1, "temperature": 0.1,
			"responseMimeType": "application/json", "responseJsonSchema": json.RawMessage(schema),
		},
	})
	if err != nil {
		return "", legacyGeminiBadRequest
	}
	req, err := http.NewRequestWithContext(e.ctx, http.MethodPost, legacyGeminiEndpoint(model), bytes.NewReader(data))
	if err != nil {
		return "", legacyGeminiBadRequest
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-goog-api-key", e.legacyKey)
	defer req.Header.Del("x-goog-api-key")

	res, err := e.httpClient.Do(req)
	if err != nil {
		if e.ctx.Err() != nil {
			return "", legacyGeminiCancelled
		}
		retryAt = time.Now().Add(30 * time.Second)
		return "", legacyGeminiRemote
	}
	defer res.Body.Close()
	body, readErr := core.ReadBoundedResponse(res.Body, 1<<20)
	if e.ctx.Err() != nil {
		return "", legacyGeminiCancelled
	}
	var reply geminiResponse
	if res.StatusCode != http.StatusOK {
		if readErr == nil && len(body) <= 16<<10 {
			_ = json.Unmarshal(body, &reply)
		}
		reason, until, review := legacyGeminiFailure(res.StatusCode, res.Header, reply.Error, time.Now())
		retryAt, needsReview = until, review
		return "", reason
	}
	media, _, mimeErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if readErr != nil || mimeErr != nil || media != "application/json" || json.Unmarshal(body, &reply) != nil {
		return "", legacyGeminiBadReply
	}
	if reply.Error != nil {
		reason, until, review := legacyGeminiFailure(res.StatusCode, res.Header, reply.Error, time.Now())
		retryAt, needsReview = until, review
		return "", reason
	}
	if reply.PromptFeedback.BlockReason != "" || len(reply.Candidates) != 1 || reply.Candidates[0].FinishReason != "STOP" || reply.Candidates[0].Content.Role != "model" {
		return "", legacyGeminiBadReply
	}
	var output strings.Builder
	for _, part := range reply.Candidates[0].Content.Parts {
		if part.Thought {
			continue
		}
		if part.Text == "" || len(part.Text) > (16<<10)-output.Len() {
			return "", legacyGeminiBadReply
		}
		output.WriteString(part.Text)
	}
	if text := strings.TrimSpace(output.String()); strings.HasPrefix(text, "{") && json.Valid([]byte(text)) {
		return text, nil
	}
	return "", legacyGeminiBadReply
}
