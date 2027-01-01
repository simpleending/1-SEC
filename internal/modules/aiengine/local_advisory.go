package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	localAdvisoryInterval  = 10 * time.Second
	localAdvisoryTimeout   = 5 * time.Second
	localAdvisoryMaxTokens = 64
	localAdvisoryMaxReply  = 8192
	advisoryMaxText        = 256 // bytes of the answer itself
)

var (
	localModelAlias = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)
	localIPv4       = netip.MustParseAddr("127.0.0.1")
	errLocalConfig  = errors.New("local advisory requires a numeric HTTP loopback origin with an explicit port and a supported model identifier")
	errLocalSelect  = errors.New("select exactly one local advisory runtime with its documented lower-case key")
	errLocalConfirm = errors.New("confirm an isolated local-only runtime with its approved model already loaded")
)

type localRuntimeProfile struct {
	key                  string
	schema, cacheControl bool
	reasoning            string
	experimental         bool
}

var localRuntimeProfiles = [...]localRuntimeProfile{
	{key: "llama_cpp", schema: true, cacheControl: true, reasoning: "none"},
	{key: "ollama", schema: true, reasoning: "none"},
	{key: "lm_studio", schema: true},
	{key: "mlx_lm", experimental: true},
}

type localAdvisorySettings struct {
	addr    netip.AddrPort
	model   string
	profile int
}

type localAdvisoryState string

const (
	localAdvisoryUnselected         localAdvisoryState = "unselected"
	localAdvisoryInvalid            localAdvisoryState = "invalid"
	localAdvisoryConfiguredUnprobed localAdvisoryState = "configured_unprobed"
)

// The zero value is uninspected. No endpoint, model, health or isolation
// attestation is carried across this private configuration boundary.
type localAdvisoryCapability struct {
	state                        localAdvisoryState
	runtime                      string
	experimental, requestsSchema bool
}

func (c localAdvisoryCapability) selected() bool {
	return c.state == localAdvisoryConfiguredUnprobed || c.state == localAdvisoryInvalid
}

func inspectLocalAdvisory(settings map[string]any) (localAdvisorySettings, localAdvisoryCapability, error) {
	if settings == nil {
		return localAdvisorySettings{}, localAdvisoryCapability{}, nil
	}
	cfg, selected, err := parseLocalAdvisorySettings(settings)
	switch {
	case !selected:
		return cfg, localAdvisoryCapability{state: localAdvisoryUnselected}, nil
	case err != nil:
		return cfg, localAdvisoryCapability{state: localAdvisoryInvalid}, err
	default:
		profile := localRuntimeProfiles[cfg.profile]
		return cfg, localAdvisoryCapability{localAdvisoryConfiguredUnprobed, profile.key, profile.experimental, profile.schema}, nil
	}
}

// ValidateLocalAdvisorySettings validates opt-in configuration without probing
// the runtime. A present but invalid block still selects local-only mode.
func ValidateLocalAdvisorySettings(settings map[string]any) (bool, error) {
	_, capability, err := inspectLocalAdvisory(settings)
	return capability.selected(), err
}

func parseLocalAdvisorySettings(settings map[string]any) (localAdvisorySettings, bool, error) {
	var raw any
	profile := -1
	for key, value := range settings {
		for i, runtime := range localRuntimeProfiles {
			if !strings.EqualFold(strings.TrimSpace(key), runtime.key) {
				continue
			}
			if key != runtime.key || profile != -1 {
				return localAdvisorySettings{}, true, errLocalSelect
			}
			profile, raw = i, value
			break
		}
	}
	if profile == -1 {
		return localAdvisorySettings{}, false, nil
	}
	fields, ok := raw.(map[string]any)
	endpoint, epOK := fields["endpoint"].(string)
	model, modelOK := fields["model"].(string)
	count := 2
	key := localRuntimeProfiles[profile].key
	if key != "llama_cpp" {
		// This explicit operator requirement is not a measurement of what the
		// listener does. Do not discover, load, or attest its model from here.
		if confirmed, _ := fields["confirm_isolated_runtime"].(bool); !confirmed {
			return localAdvisorySettings{}, true, errLocalConfirm
		}
		count++
	}
	if !ok || len(fields) != count || !epOK || !modelOK || len(endpoint) > 48 || !localRuntimeModel(key, model) {
		return localAdvisorySettings{}, true, errLocalConfig
	}
	addr, err := netip.ParseAddrPort(strings.TrimPrefix(endpoint, "http://"))
	if err != nil || !localAdvisoryAddr(addr) || endpoint != "http://"+addr.String() {
		return localAdvisorySettings{}, true, errLocalConfig
	}
	return localAdvisorySettings{addr: addr, model: model, profile: profile}, true, nil
}

func localRuntimeModel(key, model string) bool {
	switch key {
	case "ollama":
		family, tag, ok := strings.Cut(model, ":")
		folded := strings.ToLower(model)
		return ok && len(model) <= 80 && localModelAlias.MatchString(family) && localModelAlias.MatchString(tag) &&
			!strings.EqualFold(tag, "latest") && !strings.Contains(folded, "cloud")
	case "mlx_lm":
		// Standard mlx_lm.server maps this reserved alias to its startup
		// --model. Other inputs can select/load a new path or repository.
		return model == "default_model"
	case "llama_cpp", "lm_studio":
		return localModelAlias.MatchString(model)
	default:
		return false
	}
}

func localAdvisoryAddr(addr netip.AddrPort) bool {
	return addr.Port() != 0 && (addr.Addr() == localIPv4 || addr.Addr() == netip.IPv6Loopback())
}

type localAdvisoryFact struct {
	Type     string `json:"type"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	queuedAt time.Time
}

type localAdvisory struct {
	endpoint string
	model    string
	profile  localRuntimeProfile
	client   *http.Client
	schemas  map[string]core.EventSchema
	queue    chan localAdvisoryFact
	started  time.Time
	next     atomic.Int64
}

func newLocalAdvisory(cfg localAdvisorySettings) *localAdvisory {
	address := cfg.addr.String()
	dialer := &net.Dialer{Timeout: localAdvisoryTimeout}
	tr := &http.Transport{
		// No environment proxy or alternate destination, even if a future
		// caller accidentally changes the request URL.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != address || !localAdvisoryAddr(cfg.addr) {
				return nil, errLocalConfig
			}
			return dialer.DialContext(ctx, network, address)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: localAdvisoryMaxReply,
	}
	return &localAdvisory{
		endpoint: "http://" + address + "/v1/chat/completions",
		model:    cfg.model,
		profile:  localRuntimeProfiles[cfg.profile],
		client: &http.Client{
			Transport: tr, Timeout: localAdvisoryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		schemas: core.EventSchemaMap(),
		queue:   make(chan localAdvisoryFact, 1),
		started: time.Now(),
	}
}

func (a *localAdvisory) offer(ctx context.Context, event *core.SecurityEvent) {
	if ctx.Err() != nil || event == nil || event.Module == ModuleName ||
		event.Severity < core.SeverityLow || event.Severity > core.SeverityCritical {
		return
	}
	now := time.Now()
	elapsed, next := int64(now.Sub(a.started)), a.next.Load()
	if elapsed < next {
		return
	}
	schema, ok := a.schemas[event.Type]
	if !ok || !a.next.CompareAndSwap(next, elapsed+int64(localAdvisoryInterval)) {
		return
	}
	fact := localAdvisoryFact{Type: schema.Type, Category: schema.Category, Severity: event.Severity.String(), queuedAt: now}
	select {
	case a.queue <- fact:
	default: // Optional work never delays registry dispatch.
	}
}

func (a *localAdvisory) work(ctx context.Context, logger zerolog.Logger) {
	defer a.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case fact := <-a.queue:
			if ctx.Err() != nil || time.Since(fact.queuedAt) > localAdvisoryTimeout {
				continue
			}
			focus, reason := a.review(ctx, fact)
			if ctx.Err() != nil {
				return
			}
			if reason != "" {
				logger.Warn().Str("reason", reason).Msg("Local AI advisory unavailable; rule-based detection continues")
				continue
			}
			// Not an alert, correlation, or response input. The log contains
			// only registered signal names and an allowlisted focus.
			logger.Info().Str("signal", fact.Type).Str("review_focus", focus).Msg("Local AI advisory; verify before acting")
		}
	}
}

const localAdvisorySchema = `{"type":"json_schema","json_schema":{"name":"local_advisory_v1","strict":true,"schema":{"type":"object","properties":{"review_focus":{"type":"string","enum":["check_identity_scope","check_source_coverage","check_change_context","insufficient_evidence"]}},"required":["review_focus"],"additionalProperties":false}}}`

func (a *localAdvisory) review(ctx context.Context, fact localAdvisoryFact) (focus, reason string) {
	input, err := json.Marshal(fact)
	if err != nil {
		return "", "request_skipped"
	}
	return a.reviewCanonicalJSON(ctx, input)
}

const localAdvisoryPrompt = `Return one JSON object {"review_focus":"..."} with a value of check_identity_scope, check_source_coverage, check_change_context, or insufficient_evidence. Focus on verification only. Do not infer a confirmed incident or direct an action.`

func (a *localAdvisory) reviewCanonicalJSON(ctx context.Context, input []byte) (focus, reason string) {
	return a.ask(ctx, input, localQuestion{localAdvisoryPrompt, localAdvisorySchema, localSignalFocus, 512, 2048, localAdvisoryTimeout, nil})
}

type localQuestion struct {
	prompt, schema string
	accept         func(string) string
	data, request  int // largest sizes in bytes
	timeout        time.Duration
	long           *answerSize // nil for an answer of one word
}

// answerSize bounds an answer that is more than one word.
type answerSize struct{ tokens, reply, text int }

func (q localQuestion) answer() answerSize {
	if q.long == nil {
		return answerSize{localAdvisoryMaxTokens, localAdvisoryMaxReply, advisoryMaxText}
	}
	return *q.long
}

// request is the exact body for one question, or nil if it is too large.
func (a *localAdvisory) request(input []byte, q localQuestion) []byte {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	if len(input) > q.data {
		return nil
	}
	var schema json.RawMessage
	if a.profile.schema {
		schema = json.RawMessage(q.schema)
	}
	var cache *bool
	if a.profile.cacheControl {
		noCache := false
		cache = &noCache
	}
	size := q.answer()
	var temperature *int
	if q.long != nil {
		temperature = new(int) // the same evidence should give the same answer
	}
	body, err := json.Marshal(struct {
		Model          string          `json:"model"`
		Messages       []message       `json:"messages"`
		ResponseFormat json.RawMessage `json:"response_format,omitempty"`
		MaxTokens      int             `json:"max_tokens"`
		Stream         bool            `json:"stream"`
		CachePrompt    *bool           `json:"cache_prompt,omitempty"`
		Reasoning      string          `json:"reasoning_effort,omitempty"`
		Temperature    *int            `json:"temperature,omitempty"`
	}{
		Model: a.model, MaxTokens: size.tokens, ResponseFormat: schema, CachePrompt: cache, Reasoning: a.profile.reasoning, Temperature: temperature,
		Messages: []message{
			{"system", q.prompt},
			{"user", string(input)},
		},
	})
	if err != nil || len(body) > q.request {
		return nil
	}
	return body
}

func (a *localAdvisory) ask(ctx context.Context, input []byte, q localQuestion) (answer, reason string) {
	body, size := a.request(input, q), q.answer()
	if body == nil || ctx.Err() != nil {
		return "", "request_skipped"
	}
	ctx, cancel := context.WithTimeout(ctx, q.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "request_skipped"
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return "", "request_failed"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", "request_failed"
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return "", "reply_rejected"
	}
	data, err := core.ReadBoundedResponse(res.Body, int64(size.reply))
	if err != nil || ctx.Err() != nil {
		return "", "reply_rejected"
	}
	if answer := chatBoundedReply(data, a.model, size.text, q.accept); answer != "" {
		return answer, ""
	}
	return "", "reply_rejected"
}

func chatBoundedReply(data []byte, model string, most int, accept func(string) string) string {
	reply := exactLocalObject(data, "model", "choices", "error")
	var choices []json.RawMessage
	if model == "" || localJSONString(reply["model"]) != model || !localFieldEmpty(reply["error"], "") ||
		json.Unmarshal(reply["choices"], &choices) != nil || len(choices) != 1 {
		return ""
	}
	choice := exactLocalObject(choices[0], "finish_reason", "message")
	msg := exactLocalObject(choice["message"], "role", "content", "tool_calls", "function_call", "refusal")
	if localJSONString(choice["finish_reason"]) != "stop" || localJSONString(msg["role"]) != "assistant" ||
		!localAdvisoryToolCallsEmpty(msg["tool_calls"]) || !localFieldEmpty(msg["function_call"], "") || !localFieldEmpty(msg["refusal"], "") {
		return ""
	}
	content := localJSONString(msg["content"])
	if len(content) > most {
		return ""
	}
	return accept(content)
}

func localSignalFocus(content string) string {
	// Consume one exact property, including its closing object and EOF.
	// Unmarshaling into a struct would also accept duplicate field names.
	d := json.NewDecoder(strings.NewReader(content))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return ""
	}
	if token, err := d.Token(); err != nil || token != "review_focus" {
		return ""
	}
	var value string
	if d.Decode(&value) != nil {
		return ""
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || d.Decode(new(json.RawMessage)) != io.EOF {
		return ""
	}
	switch value {
	case "check_identity_scope", "check_source_coverage", "check_change_context", "insufficient_evidence":
		return value
	default:
		return ""
	}
}

// Reject key ambiguity in the objects that determine whether a response is
// usable, while allowing ordinary provider metadata we do not interpret.
func exactLocalObject(data []byte, known ...string) map[string]json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil
		}
		for _, field := range known {
			if name != field && strings.EqualFold(name, field) {
				return nil
			}
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil
		}
		fields[name] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || d.Decode(new(json.RawMessage)) != io.EOF {
		return nil
	}
	return fields
}

func localJSONString(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return ""
	}
	return text
}

// localAdvisoryToolCallsEmpty only recognizes absent, null or an empty JSON
// array. Formatting whitespace inside [] does not turn it into a tool call.
func localAdvisoryToolCallsEmpty(raw json.RawMessage) bool {
	if localFieldEmpty(raw, "[]") {
		return true
	}
	const space = " \t\r\n"
	v := bytes.Trim(raw, space)
	return len(v) > 2 && v[0] == '[' && v[len(v)-1] == ']' &&
		len(bytes.Trim(v[1:len(v)-1], space)) == 0
}

func localFieldEmpty(raw json.RawMessage, other string) bool {
	v := string(bytes.TrimSpace(raw))
	return v == "" || v == "null" || v == other
}
