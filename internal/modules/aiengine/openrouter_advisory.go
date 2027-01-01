package aiengine

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	openRouterAdvisoryInterval = 30 * time.Second
	openRouterAdvisoryTimeout  = 5 * time.Second
	openRouterAdvisoryFresh    = 2 * time.Minute
	openRouterAdvisoryRouteTTL = time.Minute
	openRouterAdvisoryInput    = 1024
	openRouterAdvisoryOutput   = 64
	openRouterPriceMaxMicros   = 1_000_000_000
)

var (
	openRouterModelID             = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,95}$`)
	errOpenRouterAdvisory         = errors.New("OpenRouter advisory requires an exact model, provider, consent and bounded prices")
	errOpenRouterAdvisoryConflict = errors.New("select only one advisory provider; automatic fallback is disabled")
	errOpenRouterAdvisoryPrivacy  = errors.New("OpenRouter advisory requires administrator review of the applicable ZDR-only policy")
)

// OpenRouterAdvisoryConfig has no endpoint or secret fields. Monetary limits
// are integer millionths of a USD; token prices are per one million tokens.
type OpenRouterAdvisoryConfig struct {
	Model, ProviderSlug, ProviderName                                                 string
	KeyLimitMicros, PromptMicrosPerMillion, CompletionMicrosPerMillion, RequestMicros int64
	ZDRPolicyReviewed                                                                 bool
	size                                                                              routerSize
}

// routerSize bounds one request. The zero value is for the advisories, which
// send a few registered names; only a message review and an explained alert send
// text.
type routerSize struct {
	tokens, data, request int
	timeout               time.Duration
	long                  *answerSize // nil for an answer of one word
}

func (c OpenRouterAdvisoryConfig) bounds() routerSize {
	if c.size == (routerSize{}) {
		return routerSize{openRouterAdvisoryInput, 512, 2048, openRouterAdvisoryTimeout, nil}
	}
	return c.size
}

func (c OpenRouterAdvisoryConfig) answer() answerSize {
	if c.size.long == nil {
		return answerSize{openRouterAdvisoryOutput, openRouterSmokeReplyLimit, advisoryMaxText}
	}
	return *c.size.long
}

// OpenRouterCredentialSource is supplied only by a trusted local host bound
// to the selected dedicated, capped OpenRouter advisory credential. It must
// honor context and transfer an owned buffer (cleared by the engine). No
// environment, config field or ordinary CLI argument resolves this capability.
type OpenRouterCredentialSource func(context.Context) ([]byte, error)

// OpenRouterAdvisoryStatus reports separately what the latest bounded
// credential check and advisory exchange actually established. It exposes no
// API response, credential data, model prompt, usage, or response authority.
type OpenRouterAdvisoryStatus struct {
	State              string `json:"state"`
	Reason             string `json:"reason"`
	CredentialVerified bool   `json:"credential_verified"`
	RuntimeVerified    bool   `json:"runtime_verified"`
}

// ValidOpenRouterAdvisorySelection accepts only an exact model ID and an
// endpoint slug, not model routers or a bare provider matching many variants.
func ValidOpenRouterAdvisorySelection(model, providerSlug string) bool {
	return openRouterModelID.MatchString(model) && !strings.HasPrefix(model, "openrouter/") &&
		openRouterExactSlug.MatchString(providerSlug) && !openRouterCredentialLike(model) && !openRouterCredentialLike(providerSlug)
}

func openRouterCredentialLike(value string) bool {
	return strings.Contains(strings.ToLower(value), "sk-or-")
}

// ValidateOpenRouterAdvisorySettings performs no I/O. An invalid or mixed
// block still selects OpenRouter, so a typo cannot activate another provider.
func ValidateOpenRouterAdvisorySettings(settings map[string]any) (OpenRouterAdvisoryConfig, bool, error) {
	var raw any
	found := false
	for name, value := range settings {
		if !strings.EqualFold(strings.TrimSpace(name), "openrouter") {
			continue
		}
		if name != "openrouter" || found {
			return OpenRouterAdvisoryConfig{}, true, errOpenRouterAdvisory
		}
		raw, found = value, true
	}
	if !found {
		return OpenRouterAdvisoryConfig{}, false, nil
	}
	if _, local, _ := inspectLocalAdvisory(settings); local.selected() {
		return OpenRouterAdvisoryConfig{}, true, errOpenRouterAdvisoryConflict
	}
	fields, ok := raw.(map[string]any)
	consent, _ := fields["confirm_external_advisory"].(bool)
	policyReviewed, _ := fields["confirm_zdr_only_policy_reviewed"].(bool)
	model, _ := fields["model"].(string)
	slug, _ := fields["provider_slug"].(string)
	name, _ := fields["provider_name"].(string)
	limit, limitOK := openRouterConfigMicros(fields["key_limit_micros"])
	prompt, promptOK := openRouterConfigMicros(fields["prompt_micros_per_million"])
	completion, completionOK := openRouterConfigMicros(fields["completion_micros_per_million"])
	request, requestOK := openRouterConfigMicros(fields["request_micros"])
	c := OpenRouterAdvisoryConfig{
		Model: model, ProviderSlug: slug, ProviderName: name, KeyLimitMicros: limit,
		PromptMicrosPerMillion: prompt, CompletionMicrosPerMillion: completion, RequestMicros: request,
		ZDRPolicyReviewed: policyReviewed,
	}
	if !policyReviewed {
		return OpenRouterAdvisoryConfig{}, true, errOpenRouterAdvisoryPrivacy
	}
	if !ok || len(fields) != 9 || !consent || !ValidOpenRouterAdvisorySelection(model, slug) ||
		!openRouterProviderTag.MatchString(name) || strings.TrimSpace(name) != name || openRouterCredentialLike(name) ||
		!limitOK || !promptOK || !completionOK || !requestOK || c.reserveMicros() > limit {
		return OpenRouterAdvisoryConfig{}, true, errOpenRouterAdvisory
	}
	return c, true, nil
}

func openRouterConfigMicros(v any) (int64, bool) {
	n, ok := v.(int)
	return int64(n), ok && n >= 0 && n <= openRouterPriceMaxMicros
}

func (c OpenRouterAdvisoryConfig) reserveMicros() int64 {
	const million = 1_000_000
	return max(1, (c.PromptMicrosPerMillion*int64(c.bounds().tokens)+million-1)/million+
		(c.CompletionMicrosPerMillion*int64(c.answer().tokens)+million-1)/million+c.RequestMicros)
}

type openRouterAdvisoryEvidence struct {
	status   OpenRouterAdvisoryStatus
	observed time.Time
}

type openRouterAdvisory struct {
	cfg           OpenRouterAdvisoryConfig
	source        OpenRouterCredentialSource
	client        *http.Client
	schemas       map[string]core.EventSchema
	queue         chan localAdvisoryFact
	now           func() time.Time
	started       time.Time
	next          atomic.Int64
	evidence      atomic.Pointer[openRouterAdvisoryEvidence]
	routeObserved atomic.Pointer[time.Time]
	reserved      atomic.Int64
}

func newOpenRouterAdvisory(cfg OpenRouterAdvisoryConfig, source OpenRouterCredentialSource, client *http.Client, now func() time.Time) *openRouterAdvisory {
	if now == nil {
		now = time.Now
	}
	if client == nil || client.Transport == nil {
		client = newOpenRouterSmoke().client // fixed TLS destination; not the private pilot admission path
	}
	// Do not trust the client default even when a fixture supplies a transport.
	boundedClient := &http.Client{
		Transport:     client.Transport,
		Timeout:       cfg.bounds().timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	a := &openRouterAdvisory{
		cfg: cfg, source: source, client: boundedClient, schemas: core.EventSchemaMap(),
		queue: make(chan localAdvisoryFact, 1), now: now, started: now(),
	}
	return a
}

func (a *openRouterAdvisory) record(state, reason string, credential, runtime bool) {
	a.evidence.Store(&openRouterAdvisoryEvidence{
		status:   OpenRouterAdvisoryStatus{State: state, Reason: reason, CredentialVerified: credential, RuntimeVerified: runtime},
		observed: a.now(),
	})
}

func (a *openRouterAdvisory) status() OpenRouterAdvisoryStatus {
	cur := a.evidence.Load()
	if cur == nil {
		return OpenRouterAdvisoryStatus{State: "configured_unverified", Reason: "awaiting_eligible_event"}
	}
	age := a.now().Sub(cur.observed)
	// This slot contains only outcomes observed at runtime, not startup
	// configuration. A rejection or outage is not current forever either.
	if age < 0 || age > openRouterAdvisoryFresh {
		return OpenRouterAdvisoryStatus{State: "configured_unverified", Reason: "evidence_stale"}
	}
	return cur.status
}

func (a *openRouterAdvisory) offer(ctx context.Context, event *core.SecurityEvent) {
	if ctx == nil || ctx.Err() != nil || event == nil || event.Module == ModuleName ||
		event.Severity < core.SeverityLow || event.Severity > core.SeverityCritical {
		return
	}
	schema, ok := a.schemas[event.Type]
	if !ok {
		return
	}
	now := a.now()
	elapsed, next := int64(now.Sub(a.started)), a.next.Load()
	if elapsed < next || !a.next.CompareAndSwap(next, elapsed+int64(openRouterAdvisoryInterval)) {
		return
	}
	// A queued fact contains only registered type/category and normalized
	// severity. Never include event IDs, fields, addresses, times or input text.
	fact := localAdvisoryFact{Type: schema.Type, Category: schema.Category, Severity: event.Severity.String(), queuedAt: now}
	select {
	case a.queue <- fact:
	default:
	}
}

func (a *openRouterAdvisory) work(ctx context.Context, logger zerolog.Logger) {
	defer a.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case fact := <-a.queue:
			age := a.now().Sub(fact.queuedAt)
			if ctx.Err() != nil || age < 0 || age > openRouterAdvisoryTimeout {
				continue
			}
			focus, state := a.review(ctx, fact)
			if ctx.Err() != nil {
				return
			}
			a.record(state.State, state.Reason, state.CredentialVerified, state.RuntimeVerified)
			if !state.RuntimeVerified {
				logger.Warn().Str("reason", state.Reason).Msg("OpenRouter advisory unavailable; rule-based detection continues")
				continue
			}
			// Advisory logs are not events, alerts, or inputs to enforcement.
			logger.Info().Str("signal", fact.Type).Str("review_focus", focus).Msg("OpenRouter advisory; verify before acting")
		}
	}
}
