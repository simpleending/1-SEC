// Optional advisory explanation is a different purpose from incident triage.
// No exported path accepts a prompt, endpoint, tool or raw inventory.
package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	x "github.com/1sec-project/1sec/internal/exposureexplain"
	"regexp"
	"sync"
	"time"
)

const exposurePurpose DirectAdvisoryPurpose = "exposure_explain"
const exposurePrompt = "These six flags describe only a published vendor advisory, not an installed asset. Return JSON with one review_focus: review_sources, check_vendor_fix, review_vendor_mitigation, monitor_vendor_updates, or compare_vendor_evidence. Never supply an action or infer applicability."
const exposureSchema = `{"type":"object","properties":{"review_focus":{"type":"string","enum":["review_sources","check_vendor_fix","review_vendor_mitigation","monitor_vendor_updates","compare_vendor_evidence"]}},"required":["review_focus"],"additionalProperties":false}`
const exposureRouterSchema = `{"type":"json_schema","json_schema":{"name":"advisory_facts","strict":true,"schema":` + exposureSchema + `}}`

func exposureFocus(s string) string {
	v := exactLocalObject([]byte(s), "review_focus")
	if len(v) != 1 {
		return ""
	}
	switch f := localJSONString(v["review_focus"]); x.Focus(f) {
	case x.Verify, x.Update, x.Workaround, x.Monitor, x.Compare:
		return f
	}
	return ""
}

type ExposureRoute struct {
	provider         x.Provider
	model            string
	tenant           string
	feeds, operators map[string]bool
	call             func(context.Context, []byte, func(context.Context) bool) (string, bool)
	mu               sync.Mutex
	busy             bool
	next, timeCached time.Time
	cached           x.Facts
	focus            x.Focus
}

var exposureID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func ids(v any) map[string]bool {
	out := map[string]bool{}
	list, ok := v.([]any)
	if !ok || len(list) == 0 || len(list) > 128 {
		return nil
	}
	for _, v := range list {
		s, ok := v.(string)
		if !ok || !exposureID.MatchString(s) || out[s] {
			return nil
		}
		out[s] = true
	}
	return out
}
func (r *ExposureRoute) Permits(tenant, operator string) bool {
	return r != nil && r.tenant == tenant && r.operators[operator]
}
func (r *ExposureRoute) PublicFeed(s string) bool { return r != nil && r.feeds[s] }
func (r *ExposureRoute) Model() string            { return r.model }
func (r *ExposureRoute) Provider() x.Provider     { return r.provider }

type exposureSlot struct {
	r       *ExposureRoute
	current func() bool
}

func (s exposureSlot) Provider() x.Provider                { return s.r.provider }
func (r *ExposureRoute) Guard(current func() bool) x.Route { return exposureSlot{r, current} }
func (s exposureSlot) Choose(ctx context.Context, f x.Facts) (x.Focus, error) {
	r := s.r
	if ctx == nil || ctx.Err() != nil || s.current == nil || !s.current() {
		return "", x.ErrReady
	}
	switch f.Severity {
	case "critical", "high", "medium", "low", "none", "unknown":
	default:
		return "", x.ErrReady
	}
	r.mu.Lock()
	now := time.Now()
	if r.focus != "" && f == r.cached && now.Sub(r.timeCached) < time.Minute {
		choice := r.focus
		r.mu.Unlock()
		return choice, nil
	}
	if r.busy || now.Before(r.next) {
		r.mu.Unlock()
		return "", x.ErrReady
	}
	r.busy = true
	r.next = now.Add(5 * time.Second)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.busy = false; r.mu.Unlock() }()
	payload, err := json.Marshal(f)
	if err != nil {
		return "", x.ErrReady
	}
	focus, ok := r.call(ctx, payload, func(c context.Context) bool { return c != nil && c.Err() == nil && s.current() })
	if !ok || ctx.Err() != nil || !s.current() {
		return "", x.ErrReady
	}
	switch choice := x.Focus(focus); choice {
	case x.Verify, x.Update, x.Workaround, x.Monitor, x.Compare:
		r.mu.Lock()
		r.focus = choice
		r.cached = f
		r.timeCached = time.Now()
		r.mu.Unlock()
		return choice, nil
	}
	return "", x.ErrReady
}

// Read systemd's service-owned credential slots only when invoked. Comparing
// available peer capabilities locally prevents mistakenly provisioning a triage
// or deep credential into the explanation slot. No peer key enters a wire client.
func separateExposureKey(src OpenRouterCredentialSource, peers ...OpenRouterCredentialSource) OpenRouterCredentialSource {
	if src == nil {
		return nil
	}
	return func(ctx context.Context) ([]byte, error) {
		key, err := src(ctx)
		if err != nil {
			clear(key)
			return nil, err
		}
		for _, other := range peers {
			if other == nil {
				continue
			}
			b, e := other(ctx)
			same := bytes.Equal(b, key)
			clear(b)
			if e != nil || same {
				clear(key)
				return nil, errAdvisoryCredentialReused
			}
		}
		return key, nil
	}
}

type exposureBindings struct {
	directSource func(DirectAdvisoryPurpose, directAdvisoryProfile, bool) OpenRouterCredentialSource
	routerSource func(DirectAdvisoryPurpose, bool) OpenRouterCredentialSource
	legacyRouter func() OpenRouterCredentialSource
	reserve      func(directAdvisoryRouteConfig) func(context.Context) bool
	direct       func(directAdvisoryProfile, OpenRouterCredentialSource) directAdvisoryConnection
	router       func(OpenRouterAdvisoryConfig, OpenRouterCredentialSource) *openRouterAdvisory
	dataDir      string // for the count of paid questions when the key stands in a file
}

func NewExposureRoute(settings map[string]any, tenant string) *ExposureRoute {
	return newExposureRoute(settings, tenant, systemdBindings())
}

func systemdBindings() exposureBindings {
	return exposureBindings{systemdDirectAdvisorySource, systemdOpenRouterPurposeCredentialSource, systemdOpenRouterCredentialSource, systemdDirectAdvisoryReserve, func(p directAdvisoryProfile, s OpenRouterCredentialSource) directAdvisoryConnection {
		return directAdvisoryConnection{profile: p, source: s, client: newDirectAdvisoryClient(p, nil)}
	}, func(cfg OpenRouterAdvisoryConfig, s OpenRouterCredentialSource) *openRouterAdvisory {
		return newOpenRouterAdvisory(cfg, s, nil, time.Now)
	}, ""}
}
func newExposureRoute(settings map[string]any, tenant string, b exposureBindings) *ExposureRoute {
	m, ok := settings[string(exposurePurpose)].(map[string]any)
	if !ok || !exposureID.MatchString(tenant) || m["tenant"] != tenant || m["confirm_public_facts_only"] != true || m["confirm_spend_and_retention_reviewed"] != true {
		return nil
	}
	if _, l, _ := inspectLocalAdvisory(settings); l.selected() {
		return nil
	}
	p, _ := m["provider"].(string)
	quota, ok := m["approved_total_attempts"].(int)
	if !ok || quota < 1 || quota > 10000 {
		return nil
	}
	r := &ExposureRoute{tenant: tenant, feeds: ids(m["public_feeds"]), operators: ids(m["operators"]), provider: x.Provider(p)}
	if r.feeds == nil || r.operators == nil {
		return nil
	}
	if p == "openrouter" {
		if len(m) != 8 {
			return nil
		}
		cfg, found, err := ValidateOpenRouterAdvisorySettings(map[string]any{"openrouter": m["route"]})
		if !found || err != nil {
			return nil
		}
		src := separateExposureKey(b.routerSource(exposurePurpose, false), b.routerSource(DirectAdvisoryTriage, false), b.routerSource(DirectAdvisoryDeep, false), b.legacyRouter())
		if src == nil {
			return nil
		}
		reserve := b.reserve(directAdvisoryRouteConfig{purpose: exposurePurpose, profile: directAdvisoryProfile{provider: p}, quota: quota})
		if reserve == nil {
			return nil
		}
		router := b.router(cfg, src)
		if router == nil {
			return nil
		}
		r.model = cfg.Model
		r.call = func(ctx context.Context, data []byte, check func(context.Context) bool) (string, bool) {
			if !check(ctx) {
				return "", false
			}
			f, s := router.reviewBounded(ctx, func() ([]byte, bool) { return routerBoundedBody(cfg, data, exposurePrompt, exposureRouterSchema), true }, func(b []byte, c OpenRouterAdvisoryConfig, n int64) string {
				return routerBoundedReply(b, c, n, exposureFocus)
			}, func(c context.Context) bool { return check(c) && reserve(c) && check(c) })
			return f, s.RuntimeVerified
		}
	} else {
		prof, ok := directAdvisoryProfileFor(p)
		if !ok || m["model"] != prof.model {
			return nil
		}
		if prof.alias {
			if len(m) != 10 || m["confirm_rolling_model_alias"] != true {
				return nil
			}
		} else if len(m) != 9 {
			return nil
		}
		if m["confirm_dedicated_provider_cap"] != true {
			return nil
		}
		src := separateExposureKey(b.directSource(exposurePurpose, prof, false), b.directSource(DirectAdvisoryTriage, prof, false), b.directSource(DirectAdvisoryDeep, prof, false))
		if src == nil {
			return nil
		}
		reserve := b.reserve(directAdvisoryRouteConfig{purpose: exposurePurpose, profile: prof, quota: quota})
		if reserve == nil {
			return nil
		}
		conn := b.direct(prof, src)
		r.model = prof.model
		r.call = func(ctx context.Context, data []byte, check func(context.Context) bool) (string, bool) {
			if !check(ctx) {
				return "", false
			}
			key, e := conn.source(ctx)
			defer clear(key)
			if e != nil || !prof.acceptKey(key) || !check(ctx) {
				return "", false
			}
			if !conn.checkModel(ctx, key).ModelListed || !check(ctx) {
				return "", false
			}
			body := directBoundedBody(prof, "", exposurePrompt+"\n"+string(data), exposureSchema)
			if len(body) == 0 || !reserve(ctx) || !check(ctx) {
				return "", false
			}
			reply, why := conn.exchange(ctx, key, true, body)
			defer clear(reply)
			if why != "" {
				return "", false
			}
			focus := directBoundedReply(prof, reply, exposureFocus)
			return focus, focus != ""
		}
	}
	return r
}
