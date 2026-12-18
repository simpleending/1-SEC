package aiengine

import (
	"context"
	"time"
)

// These fields are for a private in-process v1 exercise only. Nothing
// registers a listener, negotiates a wire version, or attaches this to Fleet.
type statusSnapshotV1 struct {
	SchemaVersion uint8                  `json:"schema_version"`
	Source        statusSourceV1         `json:"source"`
	GeneratedAt   time.Time              `json:"generated_at"`
	Rows          [2]statusProviderRowV1 `json:"rows"`
}

type statusSourceV1 struct {
	Kind           string  `json:"kind"`
	ProductVersion *string `json:"product_version"`
}

type statusProviderRowV1 struct {
	Purpose         string           `json:"purpose"`
	Provider        *string          `json:"provider"`
	CredentialMode  string           `json:"credential_mode"`
	ConfiguredModel *string          `json:"configured_model"`
	EffectiveModel  *string          `json:"effective_model"`
	Status          string           `json:"status"`
	Reason          *string          `json:"reason"`
	Evidence        statusEvidenceV1 `json:"evidence"`
	Usage           statusUsageV1    `json:"usage"`
}

type statusEvidenceV1 struct {
	Source                    statusOrigin  `json:"source"`
	Freshness                 string        `json:"freshness"`
	LastObservedAt            *time.Time    `json:"last_observed_at"`
	LastOKAt                  *time.Time    `json:"last_ok_at"`
	LastOKKind                *statusOrigin `json:"last_ok_kind"`
	LastSuccessfulProbeAt     *time.Time    `json:"last_successful_probe_at"`
	LastSuccessfulInferenceAt *time.Time    `json:"last_successful_inference_at"`
	LastOKLatencyBucket       *string       `json:"last_ok_latency_bucket"`
}

type statusUsageV1 struct {
	Kind         string     `json:"kind"`
	Basis        string     `json:"basis,omitempty"`
	WindowStart  *time.Time `json:"window_start"`
	WindowEnd    *time.Time `json:"window_end"`
	Requests     *uint64    `json:"requests"`
	InputTokens  *uint64    `json:"input_tokens"`
	OutputTokens *uint64    `json:"output_tokens"`
}

// statusViewLease is process-local metadata for a trusted presentation
// adapter. Do not attach it to a web DTO. One close-only signal is shared by
// views of the same configuration; it owns no goroutine or subscriber list.
type statusViewLease struct {
	owner          *providerStatus
	done           <-chan struct{}
	at, validUntil time.Time // time bound is separate from the generation's close signal
}

func (l statusViewLease) active() bool {
	if l.owner == nil || l.done == nil {
		return false
	}
	select {
	case <-l.done:
		return false
	default:
		return true
	}
}

func (s *providerStatus) read(ctx context.Context, version uint8, grant statusReadGrant) (statusSnapshotV1, bool) {
	result, _, ok := s.readView(ctx, version, grant, nil)
	return result, ok
}

func (l statusViewLease) freshAt(now time.Time) bool {
	return statusSnapshotFreshAt(l.at, now) && now.Before(l.validUntil)
}

// readView never hands off a detached cached payload. A non-nil prior view
// must still belong to this exact read authority and configuration. It is
// reprojected under the live gate; failure means clear, not reuse.
func (s *providerStatus) readView(ctx context.Context, version uint8, grant statusReadGrant, prior *statusViewLease) (statusSnapshotV1, statusViewLease, bool) {
	if s == nil || ctx == nil || ctx.Err() != nil || version != 1 || grant != s.grant || s.authorize == nil ||
		(prior != nil && (prior.owner != s || !prior.active())) {
		return statusSnapshotV1{}, statusViewLease{}, false
	}
	var result statusSnapshotV1
	var view statusViewLease
	calls := 0
	if !s.authorize(ctx, grant, func(current [2]statusRoute) bool {
		calls++
		if calls != 1 || ctx.Err() != nil || s.now == nil {
			return false
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		now := s.now().UTC()
		if s.retired || !statusClockOK(now) || !now.Before(s.expires) || s.viewDone == nil ||
			current[statusTriage].generation == 0 || current[statusDeepAnalysis].generation == 0 ||
			current != ([2]statusRoute{s.rows[statusTriage].config.route, s.rows[statusDeepAnalysis].config.route}) ||
			(prior != nil && (prior.done != s.viewDone || !prior.freshAt(now))) {
			return false
		}
		triage, triageUntil := s.rows[statusTriage].project("triage", now)
		deep, deepUntil := s.rows[statusDeepAnalysis].project("deep_analysis", now)
		generated := now.Truncate(time.Minute)
		result = statusSnapshotV1{
			SchemaVersion: 1, Source: statusSourceV1{Kind: "local_engine"}, GeneratedAt: generated,
			Rows: [2]statusProviderRowV1{triage, deep},
		}
		// Keep the earliest expiry of the precise data we projected under
		// the same lock. A guard may cease to apply before the generic TTL.
		end := earlierStatusCutoff(generated.Add(statusSnapshotAge), s.expires, triageUntil, deepUntil)
		view = statusViewLease{s, s.viewDone, generated, end}
		return view.freshAt(now)
	}) || calls != 1 || result.SchemaVersion != 1 || ctx.Err() != nil {
		return statusSnapshotV1{}, statusViewLease{}, false
	}
	at := s.now().UTC()
	if !view.freshAt(at) || (prior != nil && !prior.freshAt(at)) ||
		!view.active() {
		return statusSnapshotV1{}, statusViewLease{}, false
	}
	return result, view, true
}

func statusMinuteOK(at time.Time) bool {
	return statusClockOK(at) && at.Equal(at.UTC().Truncate(time.Minute))
}

func (s statusSnapshotV1) freshAt(now time.Time) bool {
	return s.SchemaVersion == 1 && statusSnapshotFreshAt(s.GeneratedAt, now)
}

func statusSnapshotFreshAt(generated, now time.Time) bool {
	return statusClockOK(now) && statusMinuteOK(generated) &&
		!generated.After(now.Add(statusSkew)) && now.Before(generated.Add(statusSnapshotAge))
}

func statusEvidenceTime(at, cutoff time.Time) *time.Time {
	if !statusClockOK(at) || at.After(cutoff) {
		return nil
	}
	minute := at.UTC().Truncate(time.Minute)
	return &minute
}

func statusString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func earlierStatusCutoff(end time.Time, cutoffs ...time.Time) time.Time {
	for _, cutoff := range cutoffs {
		if !cutoff.IsZero() && (end.IsZero() || cutoff.Before(end)) {
			end = cutoff
		}
	}
	return end
}

func (s statusRowState) project(purpose string, now time.Time) (statusProviderRowV1, time.Time) {
	r := statusProviderRowV1{Purpose: purpose, CredentialMode: "none", Status: "unconfigured", Reason: statusString("not_configured"),
		Evidence: statusEvidenceV1{Source: statusConfigurationOrigin, Freshness: "no_evidence"}, Usage: statusUsageV1{Kind: "not_applicable"}}
	c := s.config
	switch c.mode {
	case statusOff:
		r.Reason = statusString("disabled")
		return r, time.Time{}
	case statusMissing:
		return r, time.Time{}
	}
	r.Usage = statusUsageV1{Kind: "unknown"}
	switch c.route.provider {
	case "llama_cpp", "ollama", "lm_studio", "mlx_lm":
		r.Provider, r.CredentialMode = statusString(c.route.provider), "local_no_key"
	case "openrouter", "openai", "anthropic", "gemini", "deepseek":
		r.Provider, r.CredentialMode = statusString(c.route.provider), "byok"
	default:
		r.CredentialMode = "unknown"
	}
	r.ConfiguredModel = statusString(c.model)
	if c.mode == statusInvalid {
		r.Status, r.Reason = "unavailable", statusString("configuration_invalid")
		return r, time.Time{}
	}

	r.Status, r.Reason = "configured_untested", statusString("not_tested")
	r.Usage = s.meter.project(now)
	var end time.Time
	if r.Usage.WindowEnd != nil {
		end = *r.Usage.WindowEnd
	}
	last := s.last
	if !s.budget.at.IsZero() && now.Before(s.budget.until) {
		last = s.budget
		end = earlierStatusCutoff(end, last.until)
	}
	observed := statusEvidenceTime(last.at, now)
	if observed == nil {
		// Skew applies to a snapshot at the reader, not to receipts that
		// are in the producing engine's future after a clock rollback.
		return r, end
	}
	r.Evidence.Source = last.origin
	r.Evidence.LastObservedAt = observed
	// An older active budget can be the selected observation. A later
	// receipt stays in history but cannot date or lend success to this view.
	history := func(o statusObservation) *time.Time {
		if o.serial > last.serial {
			return nil
		}
		return statusEvidenceTime(o.at, last.at)
	}
	r.Evidence.LastSuccessfulProbeAt = history(s.probe)
	r.Evidence.LastSuccessfulInferenceAt = history(s.inference)
	latest, stamp := s.probe, r.Evidence.LastSuccessfulProbeAt
	if next := r.Evidence.LastSuccessfulInferenceAt; next != nil && (stamp == nil || s.inference.serial > latest.serial) {
		latest, stamp = s.inference, next
	}
	if stamp != nil {
		r.Evidence.LastOKAt, r.Evidence.LastOKKind = stamp, &latest.origin
		r.Evidence.LastOKLatencyBucket = statusString(latest.latency)
	}
	if !now.Before(observed.Add(statusEvidenceAge)) ||
		(!last.until.IsZero() && !now.Before(last.until)) {
		r.Evidence.Freshness, r.Reason = "stale", statusString("evidence_stale")
		return r, end
	}
	r.Evidence.Freshness = "fresh"
	r.Status, r.Reason = last.status, statusString(last.reason)
	if r.Status == "connected" {
		r.EffectiveModel = statusString(last.model)
	}
	return r, earlierStatusCutoff(end, observed.Add(statusEvidenceAge), last.until)
}

func (m statusMeter) project(now time.Time) statusUsageV1 {
	if m.revision == 0 || now.Before(m.start) || !now.Before(m.end) || m.observed.After(now.Add(statusSkew)) {
		return statusUsageV1{Kind: "unknown"}
	}
	return statusUsageV1{Kind: "measured", Basis: "local_engine_meter", WindowStart: &m.start, WindowEnd: &m.end,
		Requests: m.requests.pointer(), InputTokens: m.input.pointer(), OutputTokens: m.output.pointer()}
}
func (c statusCounter) pointer() *uint64 {
	if !c.measured {
		return nil
	}
	return &c.n
}

func statusLatencyOK(bucket string) bool {
	switch bucket {
	case "", "lt_100ms", "100_499ms", "500_999ms", "1_4s", "5_29s", "gte_30s":
		return true
	default:
		return false
	}
}

func publicStatusModel(provider, model string) string {
	switch provider {
	case "openai":
		if model == openAISyntheticModel {
			return model
		}
	case "anthropic":
		if model == anthropicSyntheticModel {
			return model
		}
	case "gemini":
		if model == geminiDirectModel || model == "gemini-flash-lite-latest" || model == "gemini-flash-latest" {
			return model
		}
	case "deepseek":
		if model == deepSeekDirectAlias {
			return model
		}
	case "openrouter":
		if model == openRouterTriageSmokeModel || model == openRouterSmokeModel {
			return model
		}
	}
	return ""
}

func rollingStatusModel(model string) bool {
	return model == deepSeekDirectAlias || model == "gemini-flash-lite-latest" || model == "gemini-flash-latest"
}
