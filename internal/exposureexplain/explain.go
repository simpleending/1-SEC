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

// Provider identifies the route supplied by an independently authorized, purpose-bound adapter.
// An HTTP request cannot choose an arbitrary route, and there is no fallback.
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
// Facts is projected exclusively from one independently admitted public advisory.
// Its bytes must be identical for every asset referring to the same record.
type Facts struct {
	Severity              string `json:"published_severity"`
	PublishedFix          bool   `json:"published_fix"`
	PublishedMitigation   bool   `json:"published_mitigation"`
	PublisherReportsNoFix bool   `json:"publisher_reports_no_fix"`
	Withdrawn             bool   `json:"withdrawn"`
	Disputed              bool   `json:"disputed"`
}
type localPlan struct {
	Status, Fix string
	Allowed     []Focus
}

func publicFacts(a exposure.Advisory) Facts {
	severity := "unknown"
	switch a.Severity {
	case "critical", "high", "medium", "low", "none":
		severity = a.Severity
	}
	x := Facts{Severity: severity, PublishedMitigation: a.Mitigation != "", PublisherReportsNoFix: a.Status == "no_fix_available" || a.Status == "will_not_fix", Withdrawn: a.Withdrawn != nil, Disputed: a.Disputed || a.Status == "disputed" || a.Status == "under_investigation"}
	for _, p := range a.Affected {
		for _, r := range p.Ranges {
			for _, e := range r {
				if e.Kind == "fixed" && e.Version != "" {
					x.PublishedFix = true
				}
			}
		}
	}
	return x
}
func publicFocus(x Facts, k Focus) bool {
	if k == Verify {
		return true
	}
	if x.Withdrawn {
		return false
	}
	switch k {
	case Update:
		return x.PublishedFix && !x.PublisherReportsNoFix
	case Monitor:
		return x.PublisherReportsNoFix
	case Workaround:
		return x.PublishedMitigation
	case Compare:
		return x.Disputed
	}
	return false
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

func project(f exposure.Finding) (localPlan, bool) {
	if !slices.Contains(exposure.Statuses, f.Status) {
		return localPlan{}, false
	}
	w := localPlan{Status: f.Status, Fix: exposure.FixUnknown, Allowed: []Focus{Verify}}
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
// suppress the ordinary evidence panel. The trusted caller must supply a separately
// admitted public vendor/distribution advisory, never an arbitrary request body.
// Local source identity is checked before any adapter call.
func Explain(ctx context.Context, c Consent, f exposure.Finding, admittedPublicRecord exposure.Advisory, route Route) (Result, error) {
	out := Result{Focus: Verify, Guidance: lines[Verify]}
	// Preserve retractions in the finding's full history. Unlabelled citation
	// chips for a current explanation should refer to active evidence only.
	canCite := func(s exposure.Source) bool {
		return s.Feed != "" && s.Record != "" && (!s.Withdrawn || f.Status == exposure.StatusWithdrawn)
	}
	for _, s := range f.Sources {
		if canCite(s) && len(out.Citations) < 8 {
			item := Citation{s.Feed, s.Record}
			if !slices.Contains(out.Citations, item) {
				out.Citations = append(out.Citations, item)
			}
		}
	}
	plan, ok := project(f)
	linked := false
	for _, s := range f.Sources {
		if canCite(s) && s.Withdrawn == (admittedPublicRecord.Withdrawn != nil) && s.Record == admittedPublicRecord.ID && s.Feed == admittedPublicRecord.Feed && (s.Authority == exposure.AuthorityVendor || s.Authority == exposure.AuthorityDistribution) {
			linked = true
			break
		}
	}
	if ctx == nil || ctx.Err() != nil || !c.Enabled || !c.AllowPublicFacts || !c.ExplicitRequest || route == nil || !ok || !linked || len(out.Citations) == 0 {
		return out, ErrReady
	}
	provider := route.Provider()
	if !registered(provider) {
		return out, ErrReady
	}
	facts := publicFacts(admittedPublicRecord) // no asset, finding, applicability or local state is an input
	deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	focus, err := route.Choose(deadline, facts)
	if err != nil || deadline.Err() != nil || !publicFocus(facts, focus) || !slices.Contains(plan.Allowed, focus) {
		return out, ErrReady
	}
	// The admitted record can follow eight other matching sources. Preserve its
	// citation before the API drops labels outside the operator’s feed grant.
	cited := Citation{Feed: admittedPublicRecord.Feed, Record: admittedPublicRecord.ID}
	if !slices.Contains(out.Citations, cited) {
		// A nonempty, linked record is missing only when the display cap was hit.
		out.Citations[len(out.Citations)-1] = cited
	}
	out.Assisted = true
	out.Provider = provider
	out.Focus = focus
	out.Guidance = lines[focus]
	return out, nil
}
