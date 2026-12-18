package aiengine

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

type scopedOpenRouterSettings struct {
	triage, deep *OpenRouterAdvisoryConfig
}

var errOpenRouterPurpose = errors.New("OpenRouter purpose settings require triage, deep_analysis or both, each with a complete exact route")

// ValidateOpenRouterPurposeSettings is an additive selector. The original
// openrouter advisory config remains valid on its own. Invalid scope does
// not cause another route or the legacy engine to start.
func ValidateOpenRouterPurposeSettings(settings map[string]any) (scopedOpenRouterSettings, bool, error) {
	var found bool
	var bucket map[string]any
	for name, value := range settings {
		if !strings.EqualFold(strings.TrimSpace(name), "openrouter_purposes") {
			continue
		}
		if name != "openrouter_purposes" || found {
			return scopedOpenRouterSettings{}, true, errOpenRouterPurpose
		}
		found = true
		bucket, _ = value.(map[string]any)
	}
	if !found {
		return scopedOpenRouterSettings{}, false, nil
	}
	if len(bucket) == 0 || len(bucket) > 2 {
		return scopedOpenRouterSettings{}, true, errOpenRouterPurpose
	}
	for name := range settings {
		switch {
		case strings.EqualFold(strings.TrimSpace(name), "openrouter"), strings.EqualFold(strings.TrimSpace(name), "direct_advisory"):
			return scopedOpenRouterSettings{}, true, errOpenRouterAdvisoryConflict
		}
	}
	if _, local, _ := inspectLocalAdvisory(settings); local.selected() {
		return scopedOpenRouterSettings{}, true, errOpenRouterAdvisoryConflict
	}
	var out scopedOpenRouterSettings
	for name, value := range bucket {
		purpose := DirectAdvisoryPurpose(name)
		if !validDirectAdvisoryPurpose(purpose) {
			return scopedOpenRouterSettings{}, true, errOpenRouterPurpose
		}
		route, _, err := ValidateOpenRouterAdvisorySettings(map[string]any{"openrouter": value})
		if err != nil {
			return scopedOpenRouterSettings{}, true, err
		}
		if purpose == DirectAdvisoryTriage {
			out.triage = &route
		} else {
			out.deep = &route
		}
	}
	return out, true, nil
}

type scopedOpenRouterBinding struct {
	source func(DirectAdvisoryPurpose, bool) OpenRouterCredentialSource
	http   func(DirectAdvisoryPurpose) *http.Client
}

type scopedOpenRouterRuntime struct {
	triage, deep *scopedOpenRouterWorker
}

type scopedOpenRouterWorker struct {
	purpose DirectAdvisoryPurpose
	advice  *openRouterAdvisory
	queue   chan []localAdvisoryFact
}

func newScopedOpenRouterRuntime(ctx context.Context, cfg scopedOpenRouterSettings, bind scopedOpenRouterBinding, sources [2]OpenRouterCredentialSource, logger zerolog.Logger) *scopedOpenRouterRuntime {
	r := new(scopedOpenRouterRuntime)
	makeSlot := func(purpose DirectAdvisoryPurpose, route *OpenRouterAdvisoryConfig, source OpenRouterCredentialSource) *scopedOpenRouterWorker {
		if route == nil {
			return nil
		}
		w := &scopedOpenRouterWorker{purpose: purpose}
		if source == nil {
			logger.Warn().Str("purpose", string(purpose)).Msg("OpenRouter purpose unavailable; scoped credential is not bound")
			return w
		}
		var client *http.Client
		if bind.http != nil {
			client = bind.http(purpose)
		}
		w.advice = newOpenRouterAdvisory(*route, source, client, nil)
		w.queue = make(chan []localAdvisoryFact, 1)
		go w.run(ctx, logger.With().Str("purpose", string(purpose)).Logger())
		return w
	}
	r.triage = makeSlot(DirectAdvisoryTriage, cfg.triage, sources[0])
	r.deep = makeSlot(DirectAdvisoryDeep, cfg.deep, sources[1])
	return r
}

func (w *scopedOpenRouterWorker) status() OpenRouterAdvisoryStatus {
	if w == nil {
		return OpenRouterAdvisoryStatus{State: "not_configured", Reason: "purpose_not_selected"}
	}
	if w.advice == nil {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: "credential_source_unavailable"}
	}
	return w.advice.status()
}

func (w *scopedOpenRouterWorker) enqueue(now time.Time, facts []localAdvisoryFact) {
	a := w.advice
	elapsed, next := int64(now.Sub(a.started)), a.next.Load()
	if elapsed < next || !a.next.CompareAndSwap(next, elapsed+int64(openRouterAdvisoryInterval)) {
		return
	}
	select {
	case w.queue <- facts:
	default:
	}
}

func (w *scopedOpenRouterWorker) run(ctx context.Context, logger zerolog.Logger) {
	defer w.advice.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case facts := <-w.queue:
			age := time.Since(facts[0].queuedAt)
			if ctx.Err() != nil || age < 0 || age > openRouterAdvisoryTimeout {
				continue
			}
			focus, status := w.advice.reviewPurpose(ctx, directAdvisoryInput{Purpose: w.purpose, Facts: facts})
			if ctx.Err() != nil {
				return
			}
			w.advice.record(status.State, status.Reason, status.CredentialVerified, status.RuntimeVerified)
			if focus == "" {
				logger.Warn().Str("reason", status.Reason).Msg("OpenRouter purpose advisory unavailable; rule-based detection continues")
				continue
			}
			logger.Info().Int("signal_count", len(facts)).Str("review_focus", focus).Msg("OpenRouter purpose advisory; verify before acting")
		}
	}
}
