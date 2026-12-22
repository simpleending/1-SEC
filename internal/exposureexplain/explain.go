// Package exposureexplain defines a private optional explanation boundary.
// It has no network client, configuration reader, action executor, event emitter,
// or live binding. A local user-action adapter must establish authorization first.
package exposureexplain

import (
	"context"
	"errors"
	"github.com/1sec-project/1sec/internal/exposure"
	"slices"
	"time"
)

// An existing, independently authorized, purpose-bound adapter supplies the route.
// It is not chosen by an arbitrary HTTP request. There is deliberately no fallback.
type Provider string

const (
	OpenRouter Provider = "openrouter"
	Gemini     Provider = "gemini"
	Claude     Provider = "anthropic"
	OpenAI     Provider = "openai"
	DeepSeek   Provider = "deepseek"
	Local      Provider = "local"
)

type Focus string

const (
	Verify     Focus = "review_sources"
	Update     Focus = "check_vendor_fix"
	Workaround Focus = "review_vendor_mitigation"
	Monitor    Focus = "monitor_vendor_updates"
	Refresh    Focus = "refresh_evidence"
	Compare    Focus = "compare_vendor_evidence"
)

// Facts is the entire object permitted across this boundary. No identifiers,
// names, versions, source links, evidence prose or user-entered text are representable.
type Facts struct {
	Status   string  `json:"applicability"`
	Fix      string  `json:"vendor_fix_state"`
	Priority bool    `json:"listed_in_public_priority_catalog"`
	Allowed  []Focus `json:"eligible_focus"`
}
type Route interface {
	// Provider is metadata from trusted configuration, not user-submitted text.
	Provider() Provider
	// Choose returns one closed enum, not provider-authored text. The integration
	// must enforce its own additional credential, model, timeout, quota and rate gates.
	Choose(context.Context, Facts) (Focus, error)
}
type Consent struct{ Enabled, AllowPublicFacts, ExplicitRequest bool }
type Citation struct{ Feed, Record string } // local identifiers only, never sent to Route
type Result struct {
	Assisted  bool
	Provider  Provider
	Focus     Focus
	Guidance  string
	Citations []Citation
}

var ErrReady = errors.New("optional explanation unavailable; use the finding and vendor evidence")
var lines = map[Focus]string{
	Verify:     "Read the linked local advisory evidence before making any change.",
	Update:     "Review the vendor's fixed version and update instructions. Verify the installed version again after updating.",
	Workaround: "Review the mitigation in the vendor advisory. A mitigation is not a confirmed fix.",
	Monitor:    "No published fix is confirmed by the current evidence. Monitor the vendor for a supported update.",
	Refresh:    "Refresh the supplied inventory and advisory evidence before drawing conclusions.",
	Compare:    "Compare the authoritative evidence. Do not treat uncertain or conflicting records as an applicable fix.",
}

func registered(p Provider) bool {
	switch p {
	case OpenRouter, Gemini, Claude, OpenAI, DeepSeek, Local:
		return true
	}
	return false
}

func project(f exposure.Finding) (Facts, bool) {
	if !slices.Contains(exposure.Statuses, f.Status) {
		return Facts{}, false
	}
	w := Facts{Status: f.Status, Priority: f.KnownExploited, Fix: exposure.FixUnknown, Allowed: []Focus{Verify}}
	// Staleness and conflicting sources take precedence over all repair advice.
	if f.AdvisoryStale || f.Status == exposure.StatusStale {
		w.Status = exposure.StatusStale
		w.Allowed = append(w.Allowed, Refresh)
		return w, true
	}
	if f.Conflict || f.Disputed || f.Status == exposure.StatusReview || f.Status == exposure.StatusUnknown || f.Status == exposure.StatusUnsupported {
		w.Status = exposure.StatusReview
		w.Allowed = append(w.Allowed, Compare)
		return w, true
	}
	// Clear/withdrawn results cannot generate instructions to patch.
	if f.Status != exposure.StatusAffected && f.Status != exposure.StatusNoFix {
		return w, true
	}
	switch f.FixState {
	case exposure.FixVersion:
		if f.Status == exposure.StatusAffected && f.FixedVersion != "" {
			w.Fix = exposure.FixVersion
			w.Allowed = append(w.Allowed, Update)
		}
	case exposure.FixMitigation:
		if f.Mitigation != "" {
			w.Fix = exposure.FixMitigation
			w.Allowed = append(w.Allowed, Workaround)
		}
	case exposure.FixNone:
		if f.Status == exposure.StatusNoFix {
			w.Fix = exposure.FixNone
			w.Allowed = append(w.Allowed, Monitor)
		}
	}
	return w, true
}

// Explain never changes a finding or controls source state. Route failures do not
// suppress the ordinary evidence panel. Citations are resolved only from local data.
func Explain(ctx context.Context, c Consent, f exposure.Finding, route Route) (Result, error) {
	out := Result{Focus: Verify, Guidance: lines[Verify]}
	for _, s := range f.Sources {
		if s.Feed != "" && s.Record != "" && len(out.Citations) < 8 {
			item := Citation{s.Feed, s.Record}
			if !slices.Contains(out.Citations, item) {
				out.Citations = append(out.Citations, item)
			}
		}
	}
	facts, ok := project(f)
	if ctx == nil || ctx.Err() != nil || !c.Enabled || !c.AllowPublicFacts || !c.ExplicitRequest || route == nil || !ok || len(out.Citations) == 0 {
		return out, ErrReady
	}
	provider := route.Provider()
	if !registered(provider) {
		return out, ErrReady
	}
	allowed := slices.Clone(facts.Allowed) // prevent an adapter mutating the response allowlist through the request
	deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	focus, err := route.Choose(deadline, facts)
	if err != nil || deadline.Err() != nil || !slices.Contains(allowed, focus) {
		return out, ErrReady
	}
	out.Assisted = true
	out.Provider = provider
	out.Focus = focus
	out.Guidance = lines[focus]
	return out, nil
}
