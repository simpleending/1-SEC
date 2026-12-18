package aiengine

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// LocalAdvisoryPurposeStatus carries local observations only. Endpoint
// and alias are omitted, as a configured listener is not yet verified.
type LocalAdvisoryPurposeStatus struct {
	State, Reason   string
	RuntimeVerified bool
}

type scopedLocalSnapshot struct {
	status LocalAdvisoryPurposeStatus
	at     time.Time
}

type scopedLocalAdvisory struct {
	advice   *localAdvisory
	purpose  DirectAdvisoryPurpose
	queue    chan directAdvisoryInput
	observed atomic.Pointer[scopedLocalSnapshot]
}

func (e *Engine) LocalAdvisoryStatus(p DirectAdvisoryPurpose) LocalAdvisoryPurposeStatus {
	if e == nil {
		return LocalAdvisoryPurposeStatus{State: "not_configured", Reason: "no_scoped_local_selection"}
	}
	if e.advisorySelectorInvalid {
		return LocalAdvisoryPurposeStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	if !e.localPurposesSelected {
		return LocalAdvisoryPurposeStatus{State: "not_configured", Reason: "no_scoped_local_selection"}
	}
	i := advisoryPurposeIndex(p)
	// A valid selection for one purpose does not establish a runtime for another.
	// Preserve the previous lifecycle reporting for an invalid scoped configuration.
	routes := e.purposeAdvisory
	if routes != nil && (i < 0 || e.localPurposes[i] == nil) {
		return LocalAdvisoryPurposeStatus{State: "not_configured", Reason: "purpose_not_selected"}
	}
	if e.ctx != nil && e.ctx.Err() != nil {
		return LocalAdvisoryPurposeStatus{State: "stopped", Reason: "engine_stopped"}
	}
	if routes == nil {
		return LocalAdvisoryPurposeStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	s := e.localPurposes[i].observed.Load()
	if s == nil {
		return LocalAdvisoryPurposeStatus{State: "configured_unverified", Reason: "awaiting_eligible_signal"}
	}
	if age := time.Since(s.at); age < 0 || age > directAdvisoryStatusTTL {
		return LocalAdvisoryPurposeStatus{State: "configured_unverified", Reason: "evidence_stale"}
	}
	return s.status
}

func newScopedLocalAdvisory(cfg localAdvisorySettings, p DirectAdvisoryPurpose) *scopedLocalAdvisory {
	return &scopedLocalAdvisory{advice: newLocalAdvisory(cfg), purpose: p, queue: make(chan directAdvisoryInput, 1)}
}

func (w *scopedLocalAdvisory) enqueue(now time.Time, facts []localAdvisoryFact) {
	elapsed, next := int64(now.Sub(w.advice.started)), w.advice.next.Load()
	if elapsed < next || !w.advice.next.CompareAndSwap(next, elapsed+int64(localAdvisoryInterval)) {
		return
	}
	select {
	case w.queue <- directAdvisoryInput{Purpose: w.purpose, Facts: facts}:
	default:
	}
}

func (w *scopedLocalAdvisory) run(ctx context.Context, logger zerolog.Logger) {
	defer w.advice.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case input := <-w.queue:
			if ctx.Err() != nil || !validDirectAdvisoryInput(input) {
				continue
			}
			age := time.Since(input.Facts[0].queuedAt)
			if age < 0 || age > localAdvisoryTimeout {
				continue
			}
			data, err := json.Marshal(input)
			if err != nil {
				continue
			}
			focus, reason := w.advice.reviewCanonicalJSON(ctx, data)
			if ctx.Err() != nil {
				return
			}
			if focus == "" {
				w.observed.Store(&scopedLocalSnapshot{LocalAdvisoryPurposeStatus{State: "unavailable", Reason: reason}, time.Now()})
				logger.Warn().Str("reason", reason).Msg("Local AI purpose advisory unavailable; rule-based detection continues")
				continue
			}
			w.observed.Store(&scopedLocalSnapshot{LocalAdvisoryPurposeStatus{State: "verified_reply", Reason: "advisory_reply_verified", RuntimeVerified: true}, time.Now()})
			logger.Info().Int("signal_count", len(input.Facts)).Str("review_focus", focus).Msg("Local AI purpose advisory; verify before acting")
		}
	}
}
