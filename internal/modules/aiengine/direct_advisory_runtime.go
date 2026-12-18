package aiengine

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

const directAdvisoryInterval = 30 * time.Second
const directAdvisoryStatusTTL = 2 * time.Minute

type directAdvisoryBindings struct {
	source  func(DirectAdvisoryPurpose, directAdvisoryProfile, bool) OpenRouterCredentialSource
	reserve func(directAdvisoryRouteConfig) func(context.Context) bool
	tr      func(string) http.RoundTripper
}

type directAdvisoryRuntime struct {
	triage, deep *directAdvisoryWorker
}

type directAdvisorySnapshot struct {
	status DirectAdvisoryStatus
	at     time.Time
}

type directAdvisoryWorker struct {
	purpose    DirectAdvisoryPurpose
	route      directAdvisoryConnection
	reserve    func(context.Context) bool
	pending    chan directAdvisoryInput
	started    time.Time
	configured DirectAdvisoryStatus
	next       atomic.Int64
	status     atomic.Pointer[directAdvisorySnapshot]
}

func newDirectAdvisoryRuntime(ctx context.Context, cfg directAdvisorySettings, b directAdvisoryBindings, sources [2]OpenRouterCredentialSource, logger zerolog.Logger) *directAdvisoryRuntime {
	a := new(directAdvisoryRuntime)
	if b.reserve == nil {
		b.reserve = systemdDirectAdvisoryReserve
	}
	start := func(config *directAdvisoryRouteConfig, source OpenRouterCredentialSource) *directAdvisoryWorker {
		if config == nil {
			return nil
		}
		reserve := b.reserve(*config)
		w := &directAdvisoryWorker{
			purpose: config.purpose, started: time.Now(), pending: make(chan directAdvisoryInput, 1),
			configured: DirectAdvisoryStatus{State: "configured_unverified", Reason: "awaiting_eligible_signal", RollingAlias: config.profile.alias},
		}
		var reason string
		switch {
		case source == nil:
			reason = "credential_source_unavailable"
		case reserve == nil:
			reason = "attempt_ledger_unavailable"
		}
		if reason != "" {
			w.configured.State, w.configured.Reason = "unavailable", reason
			logger.Warn().Str("purpose", string(config.purpose)).Str("reason", reason).Msg("Direct AI advisory unavailable; rule-based detection continues")
			return w
		}
		var tx http.RoundTripper
		if b.tr != nil {
			tx = b.tr(config.profile.provider)
		}
		w.route = directAdvisoryConnection{profile: config.profile, source: source, client: newDirectAdvisoryClient(config.profile, tx)}
		w.reserve = reserve
		go w.run(ctx, logger.With().Str("purpose", string(config.purpose)).Logger())
		return w
	}
	a.triage, a.deep = start(cfg.Triage, sources[0]), start(cfg.Deep, sources[1])
	return a
}

func (w *directAdvisoryWorker) record(s DirectAdvisoryStatus) {
	w.status.Store(&directAdvisorySnapshot{status: s, at: time.Now()})
}

func (w *directAdvisoryWorker) readStatus() DirectAdvisoryStatus {
	if w == nil {
		return DirectAdvisoryStatus{State: "not_configured", Reason: "purpose_not_selected"}
	}
	s := w.status.Load()
	if s == nil {
		// These are startup facts, not an observed vendor outcome.
		return w.configured
	}
	if age := time.Since(s.at); age < 0 || age > directAdvisoryStatusTTL {
		return DirectAdvisoryStatus{State: "configured_unverified", Reason: "evidence_stale", RollingAlias: s.status.RollingAlias}
	}
	return s.status
}

func (w *directAdvisoryWorker) run(ctx context.Context, logger zerolog.Logger) {
	defer w.route.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case input := <-w.pending:
			age := time.Since(input.Facts[0].queuedAt)
			if ctx.Err() != nil || age < 0 || age > directAdvisoryTimeout {
				continue
			}
			focus, status := w.route.review(ctx, input, w.reserve)
			if ctx.Err() != nil {
				return
			}
			w.record(status)
			if focus == "" {
				logger.Warn().Str("reason", status.Reason).Msg("Direct AI advisory unavailable; rule-based detection continues")
				continue
			}
			// These enum-only review suggestions never enter the public alert
			// pipeline, deterministic history, event bus or response actuators.
			logger.Info().Str("review_focus", focus).Int("signal_count", len(input.Facts)).Msg("Direct AI advisory; verify before acting")
		}
	}
}

func (w *directAdvisoryWorker) enqueue(now time.Time, facts []localAdvisoryFact) {
	if w == nil || w.reserve == nil {
		return
	}
	current, elapsed := w.next.Load(), int64(now.Sub(w.started))
	if elapsed < current || !w.next.CompareAndSwap(current, elapsed+int64(directAdvisoryInterval)) {
		return
	}
	select {
	case w.pending <- directAdvisoryInput{Purpose: w.purpose, Facts: facts}:
	default:
	}
}
