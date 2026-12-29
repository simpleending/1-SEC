package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	timelineBytes     = 8 << 20
	timelineMaxAlerts = 4096
	timelineMaxRefs   = 16384
	timelineWindow    = 15 * time.Minute
)

type timelineSource struct {
	Scope    string           `json:"scope"`
	Engine   string           `json:"engine"`
	Rows     int              `json:"rows"`
	NotShown int              `json:"not_shown"`
	Journal  *timelineJournal `json:"review_journal,omitempty"`
}

type timelineReference struct {
	ID  string `json:"alert_id"`
	Row int    `json:"row,omitempty"`
}

type timelineAlert struct {
	Row             int                 `json:"row"`
	At              string              `json:"at"`
	Scope           string              `json:"scope"`
	Engine          string              `json:"engine"`
	ID              string              `json:"id"`
	Module          string              `json:"module"`
	Severity        string              `json:"severity"`
	Status          string              `json:"status"`
	ObservationOnly bool                `json:"observation_only,omitempty"`
	Decision        *timelineDecision   `json:"review_decision,omitempty"`
	ReviewGap       reviewGapReason     `json:"review_gap,omitempty"`
	Outcome         string              `json:"outcome,omitempty"`
	Advisory        bool                `json:"distributed_advisory,omitempty"`
	Addresses       *uint64             `json:"reported_addresses,omitempty"`
	ReferencedBy    []int               `json:"referenced_by,omitempty"`
	Related         []timelineReference `json:"related,omitempty"`
	Groups          []int               `json:"groups,omitempty"`
	Unresolved      int                 `json:"unresolved,omitempty"`
	at              time.Time
	events          map[string]string
}

type timelineMember struct {
	Engine string `json:"engine"`
	Row    int    `json:"row"`
	Role   string `json:"role"`
}
type timelineGroup struct {
	Number      int              `json:"number"`
	Scope       string           `json:"scope"`
	Reference   string           `json:"event_id"`
	EngineCount int              `json:"engine_count"`
	Members     []timelineMember `json:"members"`
}
type timelineReport struct {
	Notice       string                `json:"notice"`
	Sources      []timelineSource      `json:"sources"`
	Alerts       []timelineAlert       `json:"alerts"`
	Groups       []timelineGroup       `json:"groups"`
	CrossEngine  int                   `json:"cross_engine_groups"`
	Unresolved   int                   `json:"unresolved_references"`
	ReviewScopes []timelineReviewScope `json:"review_scopes,omitempty"`
	ReviewNotice string                `json:"review_notice,omitempty"`
}

// Fewer than limit commas guarantees a bounded array. When the count
// includes nested values, decode element by element up to the real limit.
// The caller validates the entire JSON document before reading these lists.
func decodeTimelineList[T any](data []byte, dst *[]T, limit int) error {
	if bytes.Count(data, []byte(",")) < limit {
		return json.Unmarshal(data, dst)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return fmt.Errorf("expected an array")
	}
	*dst = make([]T, 0)
	for dec.More() {
		var item T
		if len(*dst) >= limit || dec.Decode(&item) != nil {
			return fmt.Errorf("invalid or oversized array")
		}
		*dst = append(*dst, item)
	}
	return nil
}

type timelineIDs []string

func (ids *timelineIDs) UnmarshalJSON(data []byte) error {
	return decodeTimelineList(data, (*[]string)(ids), 128)
}

type timelineRows []timelineRecord

func (rows *timelineRows) UnmarshalJSON(data []byte) error {
	return decodeTimelineList(data, (*[]timelineRecord)(rows), timelineMaxAlerts)
}

// Decode only the evidence used by the timeline. Text, client details,
// addresses, sensor identities and unselected metadata stay out of output.
type timelineRecord struct {
	ID              string          `json:"id"`
	Timestamp       time.Time       `json:"timestamp"`
	Module          string          `json:"module"`
	Kind            string          `json:"type"`
	Severity        string          `json:"severity"`
	Status          string          `json:"status"`
	ObservationOnly bool            `json:"observation_only"`
	Repeats         json.RawMessage `json:"repeats"`
	Events          timelineIDs     `json:"event_ids"`
	Metadata        struct {
		SourceCount json.RawMessage `json:"source_count"`
		Parent      string          `json:"parent_event_id"`
		Flagged     string          `json:"flagged_event_id"`
		Outcome     string          `json:"outcome"`
		Evidence    string          `json:"outcome_evidence"`
		Related     timelineIDs     `json:"related_alert_ids"`
		Tenant      json.RawMessage `json:"tenant_id"`
	} `json:"metadata"`
}

func timelineUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}
func timelineEventID(s string) bool {
	if strings.HasPrefix(s, "ext-") {
		s = s[4:]
	} else if strings.HasPrefix(s, "sensor-") {
		s = s[7:]
	}
	return timelineUUID(s)
}
func timelineLabel(s string) bool {
	return inputLabel.MatchString(s) && !slices.Contains([]string{"unknown", "anonymous", "none", "null"}, strings.ToLower(s))
}

func (v timelineRecord) project(src timelineSource, known map[string]bool) (timelineAlert, error) {
	row := timelineAlert{Scope: src.Scope, Engine: src.Engine, ID: v.ID, at: v.Timestamp.UTC(), Module: v.Module, Severity: v.Severity, Status: v.Status, ObservationOnly: v.ObservationOnly, events: map[string]string{}}
	if !timelineUUID(v.ID) || row.at.IsZero() || row.at.Year() < 1 || row.at.Year() > 9999 || len(v.Repeats) != 0 || v.Module == "" {
		return row, fmt.Errorf("expected an ungrouped alert with a canonical UUID and timestamp")
	}
	if len(v.Events) > 64 || len(v.Metadata.Related) > 128 {
		return row, fmt.Errorf("reference limit exceeded")
	}
	if len(v.Metadata.Tenant) != 0 {
		var tenant string
		if json.Unmarshal(v.Metadata.Tenant, &tenant) != nil || tenant != src.Scope {
			return row, fmt.Errorf("reported tenant disagrees with the supplied scope")
		}
	}
	row.At = row.at.Format(time.RFC3339Nano)
	if !known[v.Module] && v.Module != "threat_correlator" {
		row.Module = "other"
	}
	if !timelineSeverity(row.Severity) {
		row.Severity = "UNKNOWN"
	}
	if !timelineStatus(row.Status) {
		row.Status = "UNKNOWN"
	}
	add := func(id, role string) {
		if !timelineEventID(id) {
			row.Unresolved++
			return
		}
		if _, exists := row.events[id]; !exists {
			row.events[id] = role
		}
	}
	// The tracker emits these two application reports. Neither can prove
	// independent prevention. An uncorroborated or conflicting status is explicit.
	if (v.Module == "api_fortress" || v.Module == "injection_shield" || v.Module == "llm_firewall") &&
		(v.Kind == "flagged_request_allowed" || v.Kind == "enforcement_outcome_conflict") {
		row.Outcome = "unverified"
		if v.ObservationOnly && v.Metadata.Evidence == "reported by the application" {
			switch {
			case v.Kind == "flagged_request_allowed" && v.Metadata.Outcome == "allowed_anyway":
				row.Outcome = "reported_allowed"
			case v.Kind == "enforcement_outcome_conflict" && v.Metadata.Outcome == "contradictory":
				row.Outcome = "reported_conflict"
			}
		}
		if row.Outcome != "unverified" {
			add(v.Metadata.Flagged, "flagged")
		}
	}
	for _, id := range v.Events {
		add(id, "trigger")
	}
	if v.Metadata.Parent != "" {
		add(v.Metadata.Parent, "parent")
	}
	if v.Module == "threat_correlator" && v.Kind == "distributed_finding" && v.ObservationOnly {
		row.Advisory = true
		var count uint64
		if json.Unmarshal(v.Metadata.SourceCount, &count) == nil && count >= 3 {
			row.Addresses = &count
		}
		seen := map[string]bool{}
		for _, id := range v.Metadata.Related {
			if !timelineUUID(id) || id == v.ID || seen[id] {
				row.Unresolved++
				continue
			}
			seen[id] = true
			row.Related = append(row.Related, timelineReference{ID: id})
		}
		slices.SortFunc(row.Related, func(a, b timelineReference) int { return cmp.Compare(a.ID, b.ID) })
	}
	return row, nil
}

type timelineEnvelope struct {
	Scope          string          `json:"scope"`
	Label          string          `json:"label"`
	Snapshot       json.RawMessage `json:"snapshot"`
	ReviewSnapshot json.RawMessage `json:"review_snapshot"`
}
type timelinePage struct {
	Alerts   timelineRows    `json:"alerts"`
	Total    *int            `json:"total"`
	Grouped  json.RawMessage `json:"ungrouped_total"`
	NotShown json.RawMessage `json:"not_shown"`
}

func readTimeline(src io.Reader) (timelineReport, error) {
	data, err := io.ReadAll(io.LimitReader(src, timelineBytes+1))
	if err != nil || len(data) == 0 || len(data) > timelineBytes || !utf8.Valid(data) || !unambiguousInputs(data) {
		return timelineReport{}, fmt.Errorf("expected one UTF-8 JSON document up to 8 MiB without duplicate keys")
	}
	var sources []timelineEnvelope
	if bytes.TrimSpace(data)[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if _, err := dec.Token(); err != nil {
			return timelineReport{}, fmt.Errorf("invalid source array")
		}
		for dec.More() {
			var e timelineEnvelope
			if len(sources) >= maxInputEngines || dec.Decode(&e) != nil {
				return timelineReport{}, fmt.Errorf("expected up to %d scoped sources", maxInputEngines)
			}
			sources = append(sources, e)
		}
	} else {
		sources = []timelineEnvelope{{Scope: "local", Label: "local", Snapshot: data}}
	}
	if len(sources) == 0 {
		return timelineReport{}, fmt.Errorf("no reports supplied")
	}
	r := timelineReport{Notice: "Supplied alert pages only. Labels and clocks are reported. Shared event IDs use a 15-minute window. Links do not prove a common cause or a completed response.", Alerts: []timelineAlert{}, Groups: []timelineGroup{}}
	known := builtinModuleNames()
	labels := map[[2]string]bool{}
	ids := map[[2]string]bool{}
	refs := 0
	for i, s := range sources {
		key := [2]string{strings.ToLower(s.Scope), strings.ToLower(s.Label)}
		if !timelineLabel(s.Scope) || !timelineLabel(s.Label) || labels[key] {
			return timelineReport{}, fmt.Errorf("source %d needs a valid scope and a unique engine label within it", i+1)
		}
		labels[key] = true
		var p timelinePage
		if json.Unmarshal(s.Snapshot, &p) != nil || p.Alerts == nil || p.Total == nil || *p.Total != len(p.Alerts) || len(p.Grouped) != 0 {
			return timelineReport{}, fmt.Errorf("source %d needs an ungrouped alerts page with matching total", i+1)
		}
		if *p.Total > timelineMaxAlerts-len(r.Alerts) {
			return timelineReport{}, fmt.Errorf("timeline exceeds %d alerts", timelineMaxAlerts)
		}
		source := timelineSource{Scope: s.Scope, Engine: s.Label, Rows: *p.Total}
		if len(p.NotShown) != 0 {
			var n *int
			if json.Unmarshal(p.NotShown, &n) != nil || n == nil || *n < 0 {
				return timelineReport{}, fmt.Errorf("source %d has an invalid omitted count", i+1)
			}
			source.NotShown = *n
		}
		first := len(r.Alerts)
		for j, v := range p.Alerts {
			id := [2]string{s.Scope, v.ID}
			if ids[id] {
				return timelineReport{}, fmt.Errorf("duplicate alert ID within scope at source %d row %d", i+1, j+1)
			}
			ids[id] = true
			row, err := v.project(source, known)
			if err != nil {
				return timelineReport{}, fmt.Errorf("source %d row %d: %w", i+1, j+1, err)
			}
			refs += len(v.Events) + len(v.Metadata.Related)
			if v.Metadata.Flagged != "" {
				refs++
			}
			if v.Metadata.Parent != "" {
				refs++
			}
			if refs > timelineMaxRefs {
				return timelineReport{}, fmt.Errorf("timeline exceeds %d references", timelineMaxRefs)
			}
			r.Alerts = append(r.Alerts, row)
		}
		if s.ReviewSnapshot != nil {
			source.Journal, err = attachTimelineJournal(s.ReviewSnapshot, p.Alerts, r.Alerts[first:])
			if err != nil {
				return timelineReport{}, fmt.Errorf("source %d: %w", i+1, err)
			}
			r.ReviewNotice = timelineReviewNotice
		}
		r.Sources = append(r.Sources, source)
	}
	r.link()
	r.summarizeReviews()
	return r, nil
}

// Build groups in timestamp order. Each window starts with the earliest
// included row, so a long chain of adjacent pairs cannot extend the window.
// A reference never crosses a scope. Alert references are engine-local.
func (r *timelineReport) link() {
	slices.SortFunc(r.Sources, func(a, b timelineSource) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Engine, b.Engine))
	})
	slices.SortFunc(r.Alerts, func(a, b timelineAlert) int {
		return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Engine, b.Engine), cmp.Compare(a.ID, b.ID))
	})
	byID := map[[3]string]int{}
	indexes := map[[2]string]int{}
	var candidates []timelineGroup
	for i := range r.Alerts {
		a := &r.Alerts[i]
		a.Row = i + 1
		byID[[3]string{a.Scope, a.Engine, a.ID}] = a.Row
		for event, role := range a.events {
			key := [2]string{a.Scope, event}
			idx, ok := indexes[key]
			if !ok || a.at.Sub(r.Alerts[candidates[idx].Members[0].Row-1].at) > timelineWindow {
				idx = len(candidates)
				indexes[key] = idx
				candidates = append(candidates, timelineGroup{Scope: a.Scope, Reference: event})
			}
			group := &candidates[idx]
			group.Members = append(group.Members, timelineMember{Engine: a.Engine, Row: a.Row, Role: role})
		}
		a.events = nil
	}
	for i := range r.Alerts {
		a := &r.Alerts[i]
		for j := range a.Related {
			ref := &a.Related[j]
			ref.Row = byID[[3]string{a.Scope, a.Engine, ref.ID}]
			if ref.Row == 0 {
				a.Unresolved++
			} else {
				to := &r.Alerts[ref.Row-1]
				to.ReferencedBy = append(to.ReferencedBy, a.Row)
			}
		}
		r.Unresolved += a.Unresolved
	}
	slices.SortFunc(candidates, func(a, b timelineGroup) int {
		return cmp.Or(cmp.Compare(a.Members[0].Row, b.Members[0].Row), cmp.Compare(a.Reference, b.Reference))
	})
	for _, g := range candidates {
		engines := map[string]bool{}
		hasOriginal := false
		for _, m := range g.Members {
			engines[r.Alerts[m.Row-1].Engine] = true
			if m.Role != "flagged" {
				hasOriginal = true
			}
		}
		if !hasOriginal {
			for _, m := range g.Members {
				r.Alerts[m.Row-1].Unresolved++
				r.Unresolved++
			}
			continue
		}
		if len(g.Members) < 2 {
			continue
		}
		g.Number = len(r.Groups) + 1
		g.EngineCount = len(engines)
		if g.EngineCount > 1 {
			r.CrossEngine++
		}
		for _, m := range g.Members {
			row := &r.Alerts[m.Row-1]
			row.Groups = append(row.Groups, g.Number)
		}
		r.Groups = append(r.Groups, g)
	}
}
