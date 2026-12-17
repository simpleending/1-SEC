package aiengine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type providerStatusTestHost struct {
	status  *providerStatus
	grant   statusReadGrant
	now     time.Time
	live    bool
	calls   int
	current [2]statusRoute
}

func providerStatusFixture(t *testing.T) *providerStatusTestHost {
	t.Helper()
	h := &providerStatusTestHost{
		now: time.Date(2026, 12, 15, 18, 40, 11, 0, time.UTC), live: true,
		grant: statusReadGrant{
			scope:    statusInstall{tenant: strings.Repeat("a", 64), instance: strings.Repeat("b", 64), epoch: statusEpoch{1}},
			operator: "fictional-operator", id: statusEpoch{2}, epoch: statusEpoch{3},
			permission: "providers.status.read",
		},
	}
	h.status = newProviderStatus(h.grant, h.now.Add(time.Hour), func() time.Time { return h.now },
		func(ctx context.Context, grant statusReadGrant, mark func([2]statusRoute) bool) bool {
			h.calls++
			return h.live && ctx.Err() == nil && grant == h.grant && mark(h.current)
		})
	if h.status == nil ||
		!h.configure(statusTriage, statusConfig{route: statusRoute{generation: 1}, mode: statusOff}) ||
		!h.configure(statusDeepAnalysis, statusConfig{route: statusRoute{generation: 1}, mode: statusOff}) {
		t.Fatal("could not initialize authorized synthetic status")
	}
	return h
}

func fixtureStatusRoute(provider string, gen uint64) statusRoute {
	out := statusRoute{generation: gen, provider: provider, routeRevision: strings.Repeat("2", 32)}
	switch provider {
	case "llama_cpp", "ollama", "lm_studio", "mlx_lm":
	case "openrouter":
		out.routeRevision, out.keyRevision = strings.Repeat("c", 64), strings.Repeat("f", 32)
	default:
		out.keyRevision = strings.Repeat("4", 32)
	}
	return out
}

func (h *providerStatusTestHost) configure(p statusPurpose, c statusConfig) bool {
	if !h.status.configure(p, c) {
		return false
	}
	h.current[p] = c.route
	return true
}

func (h *providerStatusTestHost) snapshot(t *testing.T) statusSnapshotV1 {
	t.Helper()
	out, ok := h.status.read(context.Background(), 1, h.grant)
	if !ok {
		t.Fatal("source-owned named fixture could not read")
	}
	return out
}

func statusText(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestProviderStatusReadRequiresNamedCurrentExactGrant(t *testing.T) {
	h := providerStatusFixture(t)
	ctx := context.Background()
	unloaded := newProviderStatus(h.grant, h.now.Add(time.Hour), func() time.Time { return h.now },
		func(_ context.Context, _ statusReadGrant, mark func([2]statusRoute) bool) bool {
			return mark([2]statusRoute{})
		})
	if _, ok := unloaded.read(ctx, 1, h.grant); ok {
		t.Fatal("unobserved configuration was represented as an actual rules-only mode")
	}
	for _, edit := range []func(*statusReadGrant){
		func(g *statusReadGrant) { g.scope.tenant = "different-tenant" },
		func(g *statusReadGrant) { g.scope.instance = "different-install" },
		func(g *statusReadGrant) { g.scope.epoch = statusEpoch{4} },
		func(g *statusReadGrant) { g.operator = "different-reader" },
		func(g *statusReadGrant) { g.id = statusEpoch{4} },
		func(g *statusReadGrant) { g.epoch = statusEpoch{4} },
		func(g *statusReadGrant) { g.permission = "read" },
	} {
		other := h.grant
		edit(&other)
		if got, ok := h.status.read(ctx, 1, other); ok || got.SchemaVersion != 0 {
			t.Fatal("a mismatched named reader received status data")
		}
	}
	if _, ok := h.status.read(ctx, 2, h.grant); ok || h.calls != 0 {
		t.Fatal("unauthorized or unsupported reads reached the source-owned fence")
	}
	before := h.status.rows
	snap := h.snapshot(t)
	if snap.SchemaVersion != 1 || snap.Source.Kind != "local_engine" || snap.Source.ProductVersion != nil ||
		snap.Rows[0].Purpose != "triage" || snap.Rows[1].Purpose != "deep_analysis" ||
		snap.Rows[0].Status != "unconfigured" || snap.Rows[0].Usage.Kind != "not_applicable" ||
		h.status.rows != before || !snap.freshAt(h.now) {
		t.Fatal("read mutated state or misstated unconfigured rules-only mode")
	}
	h.live = false
	if got, ok := h.status.read(ctx, 1, h.grant); ok || got.SchemaVersion != 0 {
		t.Fatal("revoked named read leaked a cached snapshot")
	}
	h.live = true
	h.now = h.now.Add(time.Hour)
	if _, ok := h.status.read(ctx, 1, h.grant); ok {
		t.Fatal("expired grant could still read")
	}
	h = providerStatusFixture(t)
	h.status.authorize = func(context.Context, statusReadGrant, func([2]statusRoute) bool) bool { return true }
	if _, ok := h.status.read(ctx, 1, h.grant); ok {
		t.Fatal("a success flag without the scoped callback projected status")
	}
}

func TestProviderStatusAdmittedProbeDoesNotProveInferenceModelOrMeter(t *testing.T) {
	h := providerStatusFixture(t)
	route := fixtureStatusRoute("openai", 2)
	deep := fixtureStatusRoute("gemini", 2)
	if !h.configure(statusTriage, statusConfig{route, statusReady, openAISyntheticModel}) ||
		!h.configure(statusDeepAnalysis, statusConfig{deep, statusReady, "gemini-flash-latest"}) {
		t.Fatal("fixture could not bind distinct purposes")
	}
	f, install := localHostRemoteFixture(t)
	_, local, _ := inspectLocalAdvisory(map[string]any{})
	host := newPrivateProviderRoutes(true, local, install, nil, nil, f.newRoute())
	payload, sig := f.sign(f.approval)
	bad := route
	bad.keyRevision = strings.Repeat("d", 32)
	wrongActor := f.current.Operator
	wrongActor.TenantID = strings.Repeat("d", 64)
	if got := host.runDirectProbeWithStatus(context.Background(), h.status, statusTriage, bad, f.current.Operator, payload, sig); got.AttemptStarted {
		t.Fatal("mismatched credential revision reached the guarded probe")
	}
	if got := host.runDirectProbeWithStatus(context.Background(), h.status, statusTriage, route, wrongActor, payload, sig); got.AttemptStarted ||
		len(f.events) != 0 || h.status.rows[0].issued != 0 {
		t.Fatal("a foreign scope reached either status admission or the guarded probe")
	}
	receipt := host.runDirectProbeWithStatus(context.Background(), h.status, statusTriage, route, f.current.Operator, payload, sig)
	if !receipt.AttemptStarted || receipt.Disposition != "verified_synthetic_reply" || strings.Count(strings.Join(f.events, ","), "send") != 1 {
		t.Fatal("the actual guarded fake exchange did not yield one sanitized probe result")
	}
	snap := h.snapshot(t)
	r := snap.Rows[0]
	if r.Status != "connected" || r.Evidence.Source != statusProbeOrigin ||
		r.Evidence.LastSuccessfulProbeAt == nil || r.Evidence.LastSuccessfulInferenceAt != nil ||
		r.EffectiveModel != nil || statusText(r.ConfiguredModel) != openAISyntheticModel ||
		r.Usage.Kind != "unknown" || snap.Rows[1].Status != "configured_untested" {
		t.Fatal("probe was promoted to inference, model identity, usage, or another purpose")
	}
	h.now = h.now.Add(time.Second)
	attempt := h.status.begin(statusTriage, route, statusInferenceOrigin)
	if !h.status.recordInference(attempt, statusResult{code: statusSuccess, modelProof: openAISyntheticModel, latency: "100_499ms"}) {
		t.Fatal("sanitized verified inference result did not project")
	}
	r = h.snapshot(t).Rows[0]
	if r.Evidence.LastSuccessfulProbeAt == nil || r.Evidence.LastSuccessfulInferenceAt == nil ||
		r.Evidence.LastOKKind == nil || *r.Evidence.LastOKKind != statusInferenceOrigin ||
		statusText(r.EffectiveModel) != openAISyntheticModel || statusText(r.Evidence.LastOKLatencyBucket) != "100_499ms" {
		t.Fatal("server precision did not choose the newer independent inference result within the same minute")
	}
}

func TestProviderStatusInvalidatesOldRouteKeyAndLateResults(t *testing.T) {
	h := providerStatusFixture(t)
	r := fixtureStatusRoute("gemini", 2)
	h.configure(statusTriage, statusConfig{r, statusReady, geminiDirectModel})
	older := h.status.begin(statusTriage, r, statusProbeOrigin)
	newer := h.status.begin(statusTriage, r, statusInferenceOrigin)
	if !h.status.recordInference(newer, statusResult{code: "timed_out"}) ||
		h.status.recordProbe(older, true, "verified_synthetic_reply", "contract_matched") ||
		h.status.recordInference(newer, statusResult{code: statusSuccess}) {
		t.Fatal("a slow or duplicate receipt overwrote a newer failure")
	}
	if got := h.snapshot(t).Rows[0]; got.Status != "unavailable" || statusText(got.Reason) != "timed_out" {
		t.Fatal("current timeout was not kept")
	}
	start := h.now.Truncate(time.Hour)
	if !h.status.recordMeter(statusTriage, r, statusMeter{revision: 1, start: start, end: start.Add(time.Hour),
		requests: statusCounter{0, true}}) {
		t.Fatal("could not prove old meter is erased on rotation")
	}
	pending := h.status.begin(statusTriage, r, statusInferenceOrigin)
	next := r
	next.generation++
	next.keyRevision = strings.Repeat("9", 32)
	h.current[statusTriage] = next
	if _, ok := h.status.read(context.Background(), 1, h.grant); ok {
		t.Fatal("missed key generation notification exposed a prior scope")
	}
	if !h.configure(statusTriage, statusConfig{next, statusReady, geminiDirectModel}) ||
		h.configure(statusTriage, statusConfig{r, statusReady, geminiDirectModel}) ||
		h.status.recordInference(pending, statusResult{code: statusSuccess}) ||
		h.status.begin(statusTriage, r, statusProbeOrigin).owner != nil {
		t.Fatal("a replaced route/key or stale config resurrected an earlier generation")
	}
	got := h.snapshot(t).Rows[0]
	if got.Status != "configured_untested" || got.Evidence.LastObservedAt != nil || got.Usage.Kind != "unknown" {
		t.Fatal("old evidence or meter followed the new credential")
	}
	ticket := h.status.begin(statusTriage, next, statusInferenceOrigin)
	h.status.retire()
	if _, ok := h.status.read(context.Background(), 1, h.grant); ok ||
		h.status.recordInference(ticket, statusResult{code: statusSuccess}) {
		t.Fatal("a retired in-process installation issued evidence")
	}
}

func TestProviderStatusBudgetProofAndFreshnessRemainDistinct(t *testing.T) {
	h := providerStatusFixture(t)
	r := fixtureStatusRoute("openrouter", 2)
	h.configure(statusDeepAnalysis, statusConfig{r, statusReady, openRouterSmokeModel})
	probe := h.status.begin(statusDeepAnalysis, r, statusProbeOrigin)
	if h.status.recordProbe(probe, false, "not_sent", "budget_unavailable") {
		t.Fatal("an ambiguous route ledger failure was called measured or exhausted")
	}
	if !h.status.recordProbe(probe, true, "verified_synthetic_reply", "contract_matched") {
		t.Fatal("validated synthetic result was not accepted on its own path")
	}
	h.now = h.now.Add(14 * time.Minute)
	admission := h.status.begin(statusDeepAnalysis, r, statusAdmissionOrigin)
	if !h.status.recordAdmission(admission, statusResult{code: "spend_limit_reached", until: h.now.Add(time.Minute)}) {
		t.Fatal("known binding budget was not projected")
	}
	inference := h.status.begin(statusDeepAnalysis, r, statusInferenceOrigin)
	if !h.status.recordInference(inference, statusResult{code: "rate_limited"}) {
		t.Fatal("ordinary rate limit could not be represented")
	}
	a := h.snapshot(t).Rows[1]
	if a.Status != "exhausted_budget" || statusText(a.Reason) != "spend_limit_reached" ||
		a.Evidence.Source != statusAdmissionOrigin || a.Evidence.LastSuccessfulProbeAt == nil {
		t.Fatal("known current budget did not take precedence over a generic rate limit")
	}
	h.now = h.now.Add(time.Minute)
	a = h.snapshot(t).Rows[1]
	if a.Status != "unavailable" || statusText(a.Reason) != "rate_limited" || a.EffectiveModel != nil {
		t.Fatal("admission expiry restored a stale connection or turned 429 into quota")
	}
	h.now = h.now.Add(14*time.Minute + 50*time.Second)
	a = h.snapshot(t).Rows[1]
	if a.Status != "configured_untested" || statusText(a.Reason) != "evidence_stale" ||
		a.Evidence.LastOKAt == nil || a.EffectiveModel != nil {
		t.Fatal("expired findings lost history or continued to imply live health")
	}
}

func TestProviderStatusBudgetHistoryCannotOutrunSelectedObservation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"later_minute", time.Minute},
		{"same_time_later_receipt", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := providerStatusFixture(t)
			r := fixtureStatusRoute("openrouter", 2)
			if !h.configure(statusDeepAnalysis, statusConfig{r, statusReady, openRouterSmokeModel}) {
				t.Fatal("could not configure synthetic route")
			}
			probeAt := h.now.UTC().Truncate(time.Minute)
			probe := h.status.begin(statusDeepAnalysis, r, statusProbeOrigin)
			if !h.status.recordProbe(probe, true, "verified_synthetic_reply", "contract_matched") {
				t.Fatal("could not record typed probe history")
			}
			h.now = h.now.Add(time.Minute)
			budgetAt := h.now.UTC().Truncate(time.Minute)
			cutoff := h.now.Add(3 * time.Minute)
			budget := h.status.begin(statusDeepAnalysis, r, statusAdmissionOrigin)
			if !h.status.recordAdmission(budget, statusResult{code: "spend_limit_reached", until: cutoff}) {
				t.Fatal("could not record typed budget evidence")
			}
			h.now = h.now.Add(tc.delay)
			inferenceAt := h.now.UTC().Truncate(time.Minute)
			inference := h.status.begin(statusDeepAnalysis, r, statusInferenceOrigin)
			if !h.status.recordInference(inference, statusResult{
				code: statusSuccess, modelProof: openRouterSmokeModel, latency: "100_499ms",
			}) {
				t.Fatal("could not record separate typed inference history")
			}

			row := h.snapshot(t).Rows[statusDeepAnalysis]
			e := row.Evidence
			if row.Status != "exhausted_budget" || statusText(row.Reason) != "spend_limit_reached" ||
				row.EffectiveModel != nil || e.Source != statusAdmissionOrigin || e.Freshness != "fresh" ||
				e.LastObservedAt == nil || !e.LastObservedAt.Equal(budgetAt) {
				t.Fatal("distinct later history overrode or refreshed current budget evidence")
			}
			if e.LastSuccessfulInferenceAt != nil || e.LastOKLatencyBucket != nil ||
				e.LastSuccessfulProbeAt == nil || !e.LastSuccessfulProbeAt.Equal(probeAt) ||
				e.LastOKAt == nil || !e.LastOKAt.Equal(probeAt) || e.LastOKKind == nil || *e.LastOKKind != statusProbeOrigin {
				t.Fatal("budget view included history newer than its own observation")
			}

			h.now = cutoff
			row = h.snapshot(t).Rows[statusDeepAnalysis]
			e = row.Evidence
			if row.Status != "connected" || statusText(row.EffectiveModel) != openRouterSmokeModel ||
				e.Source != statusInferenceOrigin || e.LastObservedAt == nil || !e.LastObservedAt.Equal(inferenceAt) ||
				e.LastOKAt == nil || !e.LastOKAt.Equal(inferenceAt) || e.LastOKKind == nil || *e.LastOKKind != statusInferenceOrigin ||
				e.LastSuccessfulInferenceAt == nil || !e.LastSuccessfulInferenceAt.Equal(inferenceAt) ||
				statusText(e.LastOKLatencyBucket) != "100_499ms" {
				t.Fatal("eligible retained history did not return at budget expiry")
			}
		})
	}
}

func TestProviderStatusMetersExposeMeasuredZeroNotAdmissionOrPrivateData(t *testing.T) {
	h := providerStatusFixture(t)
	l := fixtureStatusRoute("llama_cpp", 2)
	if !h.configure(statusTriage, statusConfig{l, statusReady, "D:/fictional/private/weights.gguf"}) {
		t.Fatal("fixture did not register local settings")
	}
	start := h.now.UTC().Truncate(time.Hour)
	m := statusMeter{revision: 1, start: start, end: start.Add(time.Hour), requests: statusCounter{0, true},
		output: statusCounter{5, true}}
	if !h.status.recordMeter(statusTriage, l, m) {
		t.Fatal("independently measured counters were rejected")
	}
	over := m
	over.revision++
	over.requests = statusCounter{1 << 53, true}
	if h.status.recordMeter(statusTriage, l, over) || h.status.recordMeter(statusTriage, l, m) ||
		h.status.recordMeter(statusDeepAnalysis, l, m) {
		t.Fatal("unsafe, repeated or cross-purpose counters were accepted")
	}
	out := h.snapshot(t)
	r := out.Rows[0]
	if r.Usage.Kind != "measured" || r.Usage.Requests == nil || *r.Usage.Requests != 0 || r.Usage.InputTokens != nil ||
		r.Usage.OutputTokens == nil || *r.Usage.OutputTokens != 5 || r.ConfiguredModel != nil ||
		r.EffectiveModel != nil || r.Status != "configured_untested" {
		t.Fatal("unknown was confused with measured zero or configured model/health")
	}
	data, err := json.Marshal(out)
	if err != nil || !strings.Contains(string(data), `"requests":0`) || !strings.Contains(string(data), `"input_tokens":null`) ||
		strings.Contains(string(data), "fictional") || strings.Contains(string(data), "gguf") ||
		strings.Contains(string(data), "generation") {
		t.Fatal("serialized status contained private values or incorrect nullable counters")
	}
	*r.Usage.Requests = 13
	if got := h.snapshot(t).Rows[0].Usage.Requests; got == nil || *got != 0 {
		t.Fatal("reader mutated stored measurements")
	}
	h.now = m.end
	if got := h.snapshot(t).Rows[0].Usage; got.Kind != "unknown" || got.Requests != nil {
		t.Fatal("an expired meter window remained active")
	}
}

func TestProviderStatusMinuteBoundsRejectFutureAndStaleSnapshots(t *testing.T) {
	h := providerStatusFixture(t)
	h.now = h.now.In(time.FixedZone("fixture-offset", 5*60*60+45*60))
	snap := h.snapshot(t)
	minute := h.now.UTC().Truncate(time.Minute)
	if snap.GeneratedAt.Location() != time.UTC || !snap.GeneratedAt.Equal(minute) ||
		snapshotWithoutMinute(snap).freshAt(h.now) {
		t.Fatal("view time was not a serialized UTC minute")
	}
	for _, tc := range []struct {
		name string
		age  time.Duration
		want bool
	}{
		{"future_beyond_skew", -time.Minute - time.Millisecond, false},
		{"future_at_skew", -time.Minute, true},
		{"current", 0, true},
		{"just_before_expiry", time.Minute - time.Millisecond, true},
		{"at_expiry", time.Minute, false},
		{"beyond_expiry", time.Minute + time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if snap.freshAt(minute.Add(tc.age)) != tc.want {
				t.Fatalf("snapshot age %s: want fresh=%t", tc.age, tc.want)
			}
		})
	}
}

func TestProviderStatusEvidenceExpiresAtSerializedMinuteAndAllowsExactSkew(t *testing.T) {
	h := providerStatusFixture(t)
	r := fixtureStatusRoute("openai", 2)
	if !h.configure(statusTriage, statusConfig{r, statusReady, openAISyntheticModel}) {
		t.Fatal("could not install the bounded synthetic route")
	}
	// Only a completed receipt that is not in the engine's future may be
	// stamped. Transport clock skew at the reader is a different boundary.
	h.now = h.now.Add(37*time.Second + 123*time.Millisecond).In(time.FixedZone("fixture-offset", 5*60*60+45*60))
	a := h.status.begin(statusTriage, r, statusInferenceOrigin)
	if !h.status.recordInference(a, statusResult{code: statusSuccess, modelProof: openAISyntheticModel}) {
		t.Fatal("test could not supply typed historical success")
	}
	minute := h.now.UTC().Truncate(time.Minute)
	if snap := h.snapshot(t); !snap.freshAt(minute.Add(-time.Minute)) {
		t.Fatal("an already coherent snapshot lost its accepted reader skew")
	}
	observationOffset := h.now.Sub(minute)
	for _, tc := range []struct {
		name      string
		age       time.Duration
		fresh     bool
		serialize bool
	}{
		{"clock_rollback_previous_minute", -time.Millisecond, false, false},
		{"clock_rollback_same_minute", observationOffset - time.Millisecond, false, false},
		{"actual_observation_time", observationOffset, true, true},
		{"just_before_expiry", 15*time.Minute - time.Millisecond, true, true},
		{"at_expiry", 15 * time.Minute, false, true},
		{"beyond_expiry", 15*time.Minute + time.Millisecond, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.now = minute.Add(tc.age)
			snap := h.snapshot(t)
			row := snap.Rows[statusTriage]
			wantState, wantFreshness, wantReason := "configured_untested", "stale", "evidence_stale"
			if !tc.serialize {
				wantFreshness, wantReason = "no_evidence", "not_tested"
			}
			if tc.fresh {
				wantState, wantFreshness, wantReason = "connected", "fresh", ""
			}
			if row.Status != wantState || row.Evidence.Freshness != wantFreshness ||
				statusText(row.Reason) != wantReason || (row.EffectiveModel != nil) != tc.fresh ||
				(!tc.serialize && row.Evidence.Source != statusConfigurationOrigin) {
				t.Fatalf("display age %s: got state=%q, evidence=%q", tc.age, row.Status, row.Evidence.Freshness)
			}
			for _, stamp := range []*time.Time{row.Evidence.LastObservedAt, row.Evidence.LastOKAt, row.Evidence.LastSuccessfulInferenceAt} {
				if (stamp != nil) != tc.serialize ||
					(stamp != nil && (stamp.Location() != time.UTC || !stamp.Equal(minute) || stamp.After(snap.GeneratedAt))) {
					t.Fatalf("display age %s: incorrect UTC minute history", tc.age)
				}
			}
		})
	}
}

func snapshotWithoutMinute(s statusSnapshotV1) statusSnapshotV1 {
	s.GeneratedAt = s.GeneratedAt.Add(time.Second)
	return s
}

func TestProviderStatusTypedFailuresDoNotInventCredentialBudgetOrIdentity(t *testing.T) {
	h := providerStatusFixture(t)
	r := fixtureStatusRoute("openrouter", 2)
	h.configure(statusTriage, statusConfig{r, statusReady, openRouterTriageSmokeModel})
	a := h.status.begin(statusTriage, r, statusProbeOrigin)
	if h.status.recordInference(a, statusResult{code: statusSuccess, modelProof: openRouterTriageSmokeModel}) ||
		h.status.recordProbe(a, false, "not_sent", "credential_unavailable") {
		t.Fatal("a generic probe or missing credential acquired a stronger receipt type")
	}
	if !h.status.recordProbe(a, true, "rejected", "provider_status") {
		t.Fatal("a provider rejection did not produce the conservative allowed state")
	}
	if got := h.snapshot(t).Rows[0]; got.Status != "unavailable" || statusText(got.Reason) != "provider_rejected" {
		t.Fatal("generic provider status was relabeled as authentication or quota")
	}
	a = h.status.begin(statusTriage, r, statusInferenceOrigin)
	if h.status.recordInference(a, statusResult{code: "provider_quota_exhausted", until: h.now.Add(time.Minute)}) ||
		h.status.recordInference(a, statusResult{code: "fictional-provider-text"}) ||
		!h.status.recordInference(a, statusResult{code: "credential_rejected"}) {
		t.Fatal("an unverified quota or unknown code became status evidence")
	}
	if got := h.snapshot(t).Rows[0]; got.Status != "invalid_credentials" || statusText(got.Reason) != "credential_rejected" {
		t.Fatal("typed credential rejection was not kept separate")
	}
	other := fixtureStatusRoute("deepseek", 3)
	h.configure(statusTriage, statusConfig{other, statusReady, deepSeekDirectAlias})
	a = h.status.begin(statusTriage, other, statusProbeOrigin)
	if h.status.recordProbe(a, true, "alias_reply_only", "rolling_alias_matched") ||
		h.status.recordProbe(a, true, "verified_synthetic_reply", "contract_matched") ||
		h.snapshot(t).Rows[0].Status != "configured_untested" {
		t.Fatal("a rolling alias passthrough was promoted to a verified route")
	}
	if !h.configure(statusTriage, statusConfig{statusRoute{generation: 4, provider: "unreviewed-private-selector"}, statusReady, "unknown/model/path"}) {
		t.Fatal("invalid new configuration did not retire previous evidence")
	}
	if got := h.snapshot(t).Rows[0]; got.Status != "unavailable" || statusText(got.Reason) != "configuration_invalid" ||
		got.Provider != nil || got.ConfiguredModel != nil || got.Evidence.LastObservedAt != nil {
		t.Fatal("invalid config looked healthy or serialized unknown model/provider metadata")
	}
	h.configure(statusTriage, statusConfig{statusRoute{generation: 5}, statusOff, ""})
	if got := h.snapshot(t).Rows[0]; got.Status != "unconfigured" || statusText(got.Reason) != "disabled" || got.Usage.Kind != "not_applicable" {
		t.Fatal("explicit rules-only mode did not reset the private status")
	}
}

func TestProviderStatusEvidenceClockRollbackAndOldObservation(t *testing.T) {
	h := providerStatusFixture(t)
	r := fixtureStatusRoute("openai", 2)
	h.configure(statusTriage, statusConfig{r, statusReady, openAISyntheticModel})
	a := h.status.begin(statusTriage, r, statusInferenceOrigin)
	if !h.status.recordInference(a, statusResult{code: statusSuccess, modelProof: openAISyntheticModel}) {
		t.Fatal("fresh guarded observation missing")
	}
	h.now = h.now.Add(-2 * time.Minute)
	got := h.snapshot(t).Rows[0]
	if got.Evidence.LastObservedAt != nil || got.Evidence.LastOKAt != nil || got.Status != "configured_untested" ||
		got.Evidence.Source != statusConfigurationOrigin || got.Evidence.Freshness != "no_evidence" ||
		statusText(got.Reason) != "not_tested" || got.EffectiveModel != nil {
		t.Fatal("a future result was serialized as current history after the clock changed")
	}
	h.now = h.now.Add(2*time.Minute + 15*time.Minute + time.Second)
	got = h.snapshot(t).Rows[0]
	if got.Evidence.LastOKAt == nil || got.EffectiveModel != nil || statusText(got.Reason) != "evidence_stale" {
		t.Fatal("expired verified model was not separated from historical success")
	}
}
