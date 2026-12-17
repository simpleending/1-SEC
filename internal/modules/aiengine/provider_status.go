package aiengine

import (
	"context"
	"sync"
	"time"
)

const (
	statusReadPermission        = "providers.status.read"
	statusEvidenceAge           = 15 * time.Minute
	statusSnapshotAge           = time.Minute
	statusSkew                  = time.Minute
	statusMeterMaxWindow        = 31 * 24 * time.Hour
	statusMaxCounter     uint64 = 1<<53 - 1
)

type statusEpoch [16]byte
type statusPurpose uint8

const (
	statusTriage statusPurpose = iota
	statusDeepAnalysis
)

func (p statusPurpose) valid() bool { return p <= statusDeepAnalysis }

type statusOrigin string

const (
	statusConfigurationOrigin statusOrigin = "configuration"
	statusProbeOrigin         statusOrigin = "authorized_probe"
	statusInferenceOrigin     statusOrigin = "authorized_inference"
	statusAdmissionOrigin     statusOrigin = "admission_guard"
)

type statusInstall struct {
	tenant, instance string
	epoch            statusEpoch
}

type statusReadGrant struct {
	scope      statusInstall
	operator   string
	id, epoch  statusEpoch
	permission string
}

func (g statusReadGrant) valid() bool {
	return directProviderName.MatchString(g.scope.tenant) && directProviderName.MatchString(g.scope.instance) &&
		g.scope.epoch != (statusEpoch{}) && directProviderName.MatchString(g.operator) &&
		g.id != (statusEpoch{}) && g.epoch != (statusEpoch{}) && g.permission == statusReadPermission
}

type statusRoute struct {
	generation                 uint64
	provider                   string
	routeRevision, keyRevision string
}

func (r statusRoute) valid() bool {
	if r.generation == 0 {
		return false
	}
	switch r.provider {
	case "llama_cpp", "ollama", "lm_studio", "mlx_lm":
		return directProviderHex(r.routeRevision, 32) && r.keyRevision == ""
	case "openrouter":
		return directProviderHex(r.routeRevision, 64) && directProviderHex(r.keyRevision, 32)
	case "openai", "anthropic", "gemini", "deepseek":
		return directProviderHex(r.routeRevision, 32) && directProviderHex(r.keyRevision, 32)
	default:
		return false
	}
}

type statusConfigMode uint8

const (
	statusMissing statusConfigMode = iota
	statusOff
	statusInvalid
	statusReady
)

type statusConfig struct {
	route statusRoute
	mode  statusConfigMode
	model string
}

type statusCode string

const statusSuccess statusCode = "success"

// Model identity and latency must be independently verified within a current
// inference adapter. A requested alias, fixture, or generic HTTP receipt is
// not such a proof. This struct is never decoded from a read or wire request.
type statusResult struct {
	code       statusCode
	modelProof string
	latency    string
	until      time.Time
}

type statusAttempt struct {
	owner   *providerStatus
	purpose statusPurpose
	route   statusRoute
	origin  statusOrigin
	serial  uint64
	start   time.Time
	model   string
}

type statusObservation struct {
	serial         uint64
	origin         statusOrigin
	at             time.Time
	status, reason string
	model, latency string
	until          time.Time
}

type statusCounter struct {
	n        uint64
	measured bool
}

type statusMeter struct {
	revision                uint64
	start, end              time.Time
	requests, input, output statusCounter
	observed                time.Time
}

type statusRowState struct {
	config                         statusConfig
	issued, completed              uint64
	last, budget, probe, inference statusObservation
	meter                          statusMeter
}

// One private owner per engine incarnation. Ordinary rule dispatch, alerts,
// config loading, and providers do not own or consult this optional view.
// authorize must synchronously verify this exact named read grant and pass
// the host's current in-memory routes under its authority fence, invoking
// the short projection once. It and the clock must not perform I/O/reenter.
type providerStatus struct {
	mu        sync.RWMutex
	grant     statusReadGrant
	expires   time.Time
	now       func() time.Time
	authorize func(context.Context, statusReadGrant, func([2]statusRoute) bool) bool
	retired   bool
	viewDone  chan struct{} // guarded with the projected routes
	rows      [2]statusRowState
}

func newProviderStatus(grant statusReadGrant, expires time.Time, now func() time.Time,
	authorize func(context.Context, statusReadGrant, func([2]statusRoute) bool) bool) *providerStatus {
	if !grant.valid() || !statusClockOK(expires) || now == nil || authorize == nil {
		return nil
	}
	return &providerStatus{grant: grant, expires: expires.UTC(), now: now, authorize: authorize, viewDone: make(chan struct{})}
}

func (s *providerStatus) retire() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retired = true
	if s.viewDone != nil {
		close(s.viewDone)
		s.viewDone = nil
	}
	s.rows = [2]statusRowState{}
}

// Host notifications carry a monotonic configuration generation for one
// purpose. Any change, including invalid/disabled settings and same-route key
// rotation, discards the old observation, meter, and pending attempt identity.
func (s *providerStatus) configure(p statusPurpose, c statusConfig) bool {
	if s == nil || s.now == nil || !p.valid() || c.route.generation == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired || s.viewDone == nil || c.route.generation <= s.rows[p].config.route.generation {
		return false
	}
	if c.mode > statusReady || (c.mode == statusReady && !c.route.valid()) {
		c.mode = statusInvalid
	}
	c.model = publicStatusModel(c.route.provider, c.model)
	s.rows[p] = statusRowState{config: c}
	close(s.viewDone)
	s.viewDone = make(chan struct{})
	return true
}

func statusClockOK(at time.Time) bool { return at.Year() >= 1970 && at.Year() <= 9999 }

func (s *providerStatus) begin(p statusPurpose, route statusRoute, origin statusOrigin) statusAttempt {
	if s == nil || !p.valid() || (origin != statusProbeOrigin && origin != statusInferenceOrigin && origin != statusAdmissionOrigin) {
		return statusAttempt{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := &s.rows[p]
	if s.retired || row.config.mode != statusReady || row.config.route != route || row.issued == ^uint64(0) {
		return statusAttempt{}
	}
	now := s.now().UTC()
	if !statusClockOK(now) {
		return statusAttempt{}
	}
	row.issued++
	return statusAttempt{s, p, route, origin, row.issued, now, row.config.model}
}

func (s *providerStatus) recordProbe(a statusAttempt, started bool, disposition, reason string) bool {
	if !started || a.origin != statusProbeOrigin {
		return false
	}
	var code statusCode
	switch {
	case disposition == "verified_synthetic_reply" && reason == "contract_matched" && a.route.provider != "deepseek":
		code = statusSuccess
	case disposition == "indeterminate" && reason == "exchange_not_confirmed":
		code = "unknown_failure"
	case disposition == "rejected" && reason == "invalid_reply":
		code = "invalid_response"
	case disposition == "rejected" && reason == "provider_status":
		code = "provider_rejected"
	default:
		// A rolling alias reply, ambiguous budget/key error, or missing
		// approval is not a qualified success, exhaustion or rejection.
		return false
	}
	return s.complete(a, statusResult{code: code})
}

func (s *providerStatus) recordInference(a statusAttempt, r statusResult) bool {
	return a.origin == statusInferenceOrigin && s.complete(a, r)
}

func (s *providerStatus) recordAdmission(a statusAttempt, r statusResult) bool {
	return a.origin == statusAdmissionOrigin && s.complete(a, r)
}

func statusDisposition(code statusCode) (state string) {
	switch code {
	case statusSuccess:
		return "connected"
	case "credential_rejected":
		return "invalid_credentials"
	case "usage_limit_reached", "spend_limit_reached", "provider_quota_exhausted":
		return "exhausted_budget"
	case "unreachable", "timed_out", "rate_limited", "invalid_response", "provider_rejected", "policy_denied", "runtime_unsupported", "unknown_failure":
		return "unavailable"
	default:
		return ""
	}
}

func (s *providerStatus) complete(a statusAttempt, r statusResult) bool {
	if s == nil || a.owner != s || !a.purpose.valid() || a.serial == 0 {
		return false
	}
	// A loopback advisory has no hosted credential, spend cap or
	// provider quota. Keep local resource limits and typed failures distinct.
	switch r.code {
	case "credential_rejected", "spend_limit_reached", "provider_quota_exhausted":
		for _, profile := range localRuntimeProfiles {
			if a.route.provider == profile.key {
				return false
			}
		}
	}
	state := statusDisposition(r.code)
	success := state == "connected"
	budget := state == "exhausted_budget"
	if state == "" || (a.origin == statusAdmissionOrigin && !budget && r.code != "policy_denied") ||
		(budget && a.origin != statusAdmissionOrigin) || (!budget && !r.until.IsZero()) ||
		(!success && (r.modelProof != "" || r.latency != "")) || (a.origin != statusInferenceOrigin && r.modelProof != "") ||
		!statusLatencyOK(r.latency) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.now().UTC()
	row := &s.rows[a.purpose]
	if s.retired || row.config.mode != statusReady || row.config.route != a.route || a.serial <= row.completed ||
		a.serial > row.issued || !statusClockOK(at) || at.Before(a.start) || at.Sub(a.start) > statusEvidenceAge ||
		(!row.last.at.IsZero() && at.Before(row.last.at)) {
		return false
	}
	if budget && (!statusClockOK(r.until) || !r.until.After(at) || r.until.Sub(at) > statusMeterMaxWindow) {
		return false
	}
	model := publicStatusModel(a.route.provider, r.modelProof)
	// Present presets cannot turn a rolling selector or an unrelated routing
	// label into an effective model. No current live path supplies this proof.
	if model != row.config.model || rollingStatusModel(model) {
		model = ""
	}
	observation := statusObservation{serial: a.serial, origin: a.origin, at: at, status: state, reason: string(r.code), model: model, latency: r.latency, until: r.until.UTC()}
	if success {
		observation.reason = ""
	}
	row.completed, row.last = a.serial, observation
	if budget {
		row.budget = observation
	}
	if success {
		if a.origin == statusProbeOrigin {
			row.probe = observation
		}
		if a.origin == statusInferenceOrigin {
			row.inference = observation
		}
	}
	return true
}

// The authorized meter provides completed inference counts, not admissions or
// probe usage. It owns revisions; this cache never queries billing or a key.
func (s *providerStatus) recordMeter(p statusPurpose, route statusRoute, meter statusMeter) bool {
	if s == nil || s.now == nil || !p.valid() || meter.revision == 0 || !statusMinuteOK(meter.start) || !statusMinuteOK(meter.end) ||
		!meter.end.After(meter.start) || meter.end.Sub(meter.start) > statusMeterMaxWindow ||
		(!meter.requests.measured && !meter.input.measured && !meter.output.measured) {
		return false
	}
	for _, c := range [...]statusCounter{meter.requests, meter.input, meter.output} {
		if c.n > statusMaxCounter || (!c.measured && c.n != 0) {
			return false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := &s.rows[p]
	at := s.now().UTC()
	if s.retired || row.config.route != route || row.config.mode != statusReady ||
		meter.revision <= row.meter.revision || !statusClockOK(at) ||
		at.Before(meter.start) || !at.Before(meter.end) ||
		(!row.meter.observed.IsZero() && at.Before(row.meter.observed)) {
		return false
	}
	meter.start, meter.end, meter.observed = meter.start.UTC(), meter.end.UTC(), at
	row.meter = meter
	return true
}
