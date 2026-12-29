package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Only fields needed to reconcile a saved decision. Never project reviewer
// IDs, notes or arbitrary attributes from the review journal.
type savedDecision struct {
	ID       string `json:"alert_id"`
	Module   string `json:"module"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Verdict  string `json:"verdict"`
	Kind     string `json:"reviewer_kind"`
	At       string `json:"at"`
}

type timelineJournal struct {
	State       string `json:"state"`
	Records     int    `json:"records"`
	OutsidePage int    `json:"outside_page,omitempty"`
	InvalidIDs  int    `json:"invalid_ids,omitempty"`
}

type timelineDecision struct {
	State   string `json:"state"`
	Records int    `json:"records"`
	Verdict string `json:"verdict,omitempty"`
	Kind    string `json:"reviewer_kind,omitempty"`
	At      string `json:"at,omitempty"`
}

// The journal and the alert snapshot were saved separately. A decision can
// be recorded before a status update, and the two exports can disagree.
// A later unambiguous decision supersedes an earlier one. Never break a tie
// by input order. Bad dates or inconsistent identity fields withhold credit.
func reconcileDecision(a timelineRecord, reviews []savedDecision) *timelineDecision {
	d := &timelineDecision{Records: len(reviews)}
	var latest time.Time
	tied := false
	for _, v := range reviews {
		at, err := time.Parse(time.RFC3339Nano, v.At)
		at = at.UTC()
		if err != nil || at.Before(a.Timestamp) || at.Year() < 1 || at.Year() > 9999 ||
			v.Module != a.Module || v.Type == "" || v.Type != a.Kind || v.Severity != a.Severity ||
			(v.Kind != "operator" && v.Kind != "shared_key") || !timelineStatus(v.Verdict) || !timelineSeverity(a.Severity) {
			return &timelineDecision{Records: len(reviews), State: "invalid_record"}
		}
		switch at.Compare(latest) {
		case 1:
			latest = at
			d.Kind, d.Verdict = v.Kind, v.Verdict
			tied = false
		case 0:
			tied = tied || d.Kind != v.Kind || d.Verdict != v.Verdict
		}
	}
	if tied {
		return &timelineDecision{Records: len(reviews), State: "conflicting_records"}
	}
	d.At = latest.Format(time.RFC3339Nano)
	d.State = "matched"
	if d.Verdict != a.Status {
		d.State = "status_mismatch"
	}
	return d
}

func timelineStatus(s string) bool {
	switch s {
	case "OPEN", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE":
		return true
	}
	return false
}

func timelineSeverity(s string) bool {
	switch s {
	case "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return true
	}
	return false
}

func attachTimelineJournal(raw json.RawMessage, records timelineRows, rows []timelineAlert) (*timelineJournal, error) {
	var page struct {
		Enabled   *bool           `json:"enabled"`
		Available *bool           `json:"available"`
		Reviews   json.RawMessage `json:"reviews"`
	}
	var decisions []savedDecision
	// An empty Recent result can be null, or [] on a fresh disabled engine.
	// A missing reviews field is a different document and must be refused.
	if json.Unmarshal(raw, &page) != nil || page.Enabled == nil || len(page.Reviews) == 0 ||
		decodeTimelineList(page.Reviews, &decisions, 1000) != nil ||
		(!*page.Enabled && (len(decisions) != 0 || (page.Available != nil && *page.Available))) {
		return nil, fmt.Errorf("expected a saved reviews page with at most 1000 records")
	}
	journal := &timelineJournal{Records: len(decisions)}
	switch {
	case !*page.Enabled:
		journal.State = "disabled"
	case page.Available == nil:
		journal.State = "unknown"
	case !*page.Available:
		journal.State = "unavailable"
	default:
		journal.State = "available"
	}
	if journal.State != "available" {
		return journal, nil
	}
	// Build a fresh index for every source. A local ID can never acquire a
	// decision from another file, even when the scope or ID is repeated.
	byID := make(map[string]int, len(rows))
	for i := range rows {
		byID[rows[i].ID] = i
	}
	perAlert := make(map[int][]savedDecision)
	for _, review := range decisions {
		if !timelineUUID(review.ID) {
			journal.InvalidIDs++
			continue
		}
		i, ok := byID[review.ID]
		if !ok {
			journal.OutsidePage++
			continue
		}
		perAlert[i] = append(perAlert[i], review)
	}
	for i, rr := range perAlert {
		rows[i].Decision = reconcileDecision(records[i], rr)
	}
	return journal, nil
}

// Review gaps explain only the saved pages. An omitted decision does not
// establish that a person has never reviewed the alert.
type reviewGapReason string

const (
	gapNoPage      reviewGapReason = "page_not_supplied"
	gapDisabled    reviewGapReason = "journal_disabled"
	gapUnavailable reviewGapReason = "journal_unavailable"
	gapUnknown     reviewGapReason = "availability_unknown"
	gapNoRecord    reviewGapReason = "no_matching_record"
)

func (s timelineSource) gapReason() reviewGapReason {
	if s.Journal == nil {
		return gapNoPage
	}
	switch s.Journal.State {
	case "available":
		return gapNoRecord
	case "disabled":
		return gapDisabled
	case "unavailable":
		return gapUnavailable
	default:
		return gapUnknown
	}
}

func (v reviewGapReason) Text() string {
	switch v {
	case gapNoPage:
		return "No review page supplied"
	case gapDisabled:
		return "Review journal disabled"
	case gapUnavailable:
		return "Review journal unavailable"
	case gapNoRecord:
		return "No matching record on the supplied review page"
	default:
		return "Review journal availability unknown"
	}
}

type timelineGapCount struct {
	Reason reviewGapReason `json:"reason"`
	Alerts int             `json:"alerts"`
}

type timelineReviewCounts struct {
	Alerts        int                `json:"alerts"`
	Matched       int                `json:"matched"`
	Missing       int                `json:"without_evidence"`
	Gaps          []timelineGapCount `json:"review_gaps,omitempty"`
	Disputed      int                `json:"disputed"`
	Open          int                `json:"open"`
	Acknowledged  int                `json:"acknowledged"`
	Resolved      int                `json:"resolved"`
	FalsePositive int                `json:"marked_false_positive"`
	SharedKey     int                `json:"shared_key"`
}

type timelineReviewModule struct {
	Module       string `json:"module"`
	DisputedRows []int  `json:"disputed_rows,omitempty"`
	timelineReviewCounts
}

type timelineReviewScope struct {
	Scope string `json:"scope"`
	timelineReviewCounts
	Modules    []timelineReviewModule `json:"modules"`
	Additional []timelineReviewModule `json:"additional_sources,omitempty"`
}

func (c *timelineReviewCounts) add(a *timelineAlert) {
	d := a.Decision
	c.Alerts++
	switch {
	case d == nil:
		c.Missing++
		for i := range c.Gaps {
			if c.Gaps[i].Reason == a.ReviewGap {
				c.Gaps[i].Alerts++
				return
			}
		}
		c.Gaps = append(c.Gaps, timelineGapCount{a.ReviewGap, 1})
		// Sort only when a reason first appears. Keep all five reasons in
		// guide order, independent of which alert was supplied first.
		order := []reviewGapReason{gapNoPage, gapDisabled, gapUnavailable, gapUnknown, gapNoRecord}
		slices.SortFunc(c.Gaps, func(a, b timelineGapCount) int {
			return slices.Index(order, a.Reason) - slices.Index(order, b.Reason)
		})
	case d.State != "matched":
		c.Disputed++
	default:
		c.Matched++
		switch d.Verdict {
		case "FALSE_POSITIVE":
			c.FalsePositive++
		case "ACKNOWLEDGED":
			c.Acknowledged++
		case "RESOLVED":
			c.Resolved++
		case "OPEN":
			c.Open++
		}
		if d.Kind == "shared_key" {
			c.SharedKey++
		}
	}
}

// Summarize only when at least one explicitly supplied journal exists.
// Include all supplied alerts in the denominator, even on engines for
// which a journal is unavailable. Never blend scopes or count revisions twice.
func (r *timelineReport) summarizeReviews() {
	if r.ReviewNotice == "" {
		return
	}
	indexes := map[string]int{}
	names := map[string]int{}
	for i, m := range allModules {
		names[m.Name] = i
	}
	// The same engine label can appear in different scopes.
	reasons := make(map[[2]string]reviewGapReason, len(r.Sources))
	for _, s := range r.Sources {
		reasons[[2]string{s.Scope, s.Engine}] = s.gapReason()
		if _, ok := indexes[s.Scope]; ok {
			continue
		}
		indexes[s.Scope] = len(r.ReviewScopes)
		group := timelineReviewScope{Scope: s.Scope}
		for _, m := range allModules {
			group.Modules = append(group.Modules, timelineReviewModule{Module: m.Name})
		}
		r.ReviewScopes = append(r.ReviewScopes, group)
	}
	for i := range r.Alerts {
		a := &r.Alerts[i]
		if a.Decision == nil {
			a.ReviewGap = reasons[[2]string{a.Scope, a.Engine}]
		}
		g := &r.ReviewScopes[indexes[a.Scope]]
		g.add(a)
		var m *timelineReviewModule
		if idx, ok := names[a.Module]; ok {
			m = &g.Modules[idx]
		} else {
			// The built-in list always stays at 16. The internal correlator
			// and the sanitized catch-all for unknown names are separate.
			idx := 0
			for idx < len(g.Additional) && g.Additional[idx].Module != a.Module {
				idx++
			}
			if idx == len(g.Additional) {
				g.Additional = append(g.Additional, timelineReviewModule{Module: a.Module})
			}
			m = &g.Additional[idx]
		}
		m.add(a)
		if a.Decision != nil && a.Decision.State != "matched" {
			m.DisputedRows = append(m.DisputedRows, a.Row)
		}
	}
}

func (s timelineSource) JournalText() string {
	if s.Journal == nil {
		return "Review page not supplied."
	}
	j := s.Journal
	if j.State != "available" {
		return fmt.Sprintf("Review journal %s. No decisions counted.", j.State)
	}
	return fmt.Sprintf("Journal records %d · %d outside this page · %d invalid IDs", j.Records, j.OutsidePage, j.InvalidIDs)
}

func (d timelineDecision) Text() string {
	switch d.State {
	case "invalid_record":
		return "Review withheld. Check the alert details, decision and times."
	case "conflicting_records":
		return "Review withheld. The latest records disagree."
	}
	kind := "Operator label"
	if d.Kind == "shared_key" {
		kind = "Shared key (person unknown)"
	}
	status := "Review matches"
	if d.State == "status_mismatch" {
		status = "Review differs from alert status"
	}
	return fmt.Sprintf("%s · %s · %s · %s", status, d.Verdict, kind, d.At)
}

func (c timelineReviewCounts) Summary() string {
	if c.Alerts == 0 {
		return "No alerts supplied"
	}
	return fmt.Sprintf("%d of %d matched · %d without evidence · %d disputed", c.Matched, c.Alerts, c.Missing, c.Disputed)
}

func (c timelineReviewCounts) Breakdown() string {
	if c.Matched == 0 {
		return "No matching decisions"
	}
	return fmt.Sprintf("Matched decisions  Open %d · Acknowledged %d · Resolved %d · Marked false positive %d · Shared key %d", c.Open, c.Acknowledged, c.Resolved, c.FalsePositive, c.SharedKey)
}

const timelineReviewNotice = "A match means the latest supplied decision agrees with the alert. Shared-key counts overlap the status totals. A false-positive rate requires independent labels for benign inputs."

func (m timelineReviewModule) Title() string {
	switch m.Module {
	case "threat_correlator":
		return "Internal correlator (threat_correlator)"
	case "other":
		return "Other sources"
	}
	return m.Module
}

func (s timelineReviewScope) WithAlerts() []timelineReviewModule {
	var groups []timelineReviewModule
	for _, m := range s.Modules {
		if m.Alerts > 0 {
			groups = append(groups, m)
		}
	}
	return append(groups, s.Additional...)
}

func (s timelineReviewScope) NoData() []string {
	var names []string
	for _, m := range s.Modules {
		if m.Alerts == 0 {
			names = append(names, m.Module)
		}
	}
	return names
}
