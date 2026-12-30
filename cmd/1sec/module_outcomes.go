package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

const outcomeSection = "enforcement_outcomes"

// The first six fields form a single accounting identity in outcome.Status.
// The three diagnostic counters never add requests to that total.
var savedOutcomeFields = []evidenceMetric{
	{Key: "flagged", Label: "Flagged"},
	{Key: "blocked", Label: "Reported blocked"},
	{Key: "allowed", Label: "Reported allowed"},
	{Key: "pending", Label: "Pending"},
	{Key: "contradictory", Label: "Conflicting reports"},
	{Key: "unconfirmed", Label: "Unconfirmed"},
	{Key: "untracked", Label: "No usable request ID"},
	{Key: "evicted", Label: "Evicted early"},
	{Key: "rejected", Label: "Rejected reports"},
}

const requestFields = 6

func savedOutcomes(obj evidenceObject) *evidenceSource {
	out := &evidenceSource{State: "Unknown", Metrics: slices.Clone(savedOutcomeFields)}
	var enabled *bool
	if json.Unmarshal(obj["enabled"], &enabled) != nil || enabled == nil {
		return out
	}
	fields := savedMetrics(obj, savedOutcomeFields)
	if !*enabled {
		out.State = "Off"
		for _, m := range fields {
			if m.Value != nil && *m.Value != 0 {
				out.State = "Inconsistent"
			}
		}
		return out
	}
	out.Metrics = fields
	out.State = reconcileOutcomes(fields[:requestFields])
	if out.State != "Reported" {
		// A partial or impossible split cannot satisfy a numeric requirement.
		// Independently reported diagnostics remain useful.
		copy(fields[:requestFields], savedOutcomeFields[:requestFields])
	} else {
		for _, m := range fields[requestFields:] {
			if m.Value == nil {
				out.State = "Partial"
			}
		}
	}
	return out
}

func reconcileOutcomes(fields []evidenceMetric) string {
	if fields[0].Value == nil {
		return "Partial"
	}
	// Subtract each bucket from the remaining count. Adding counters first
	// could wrap at MaxUint64 and make a contradictory reply look valid.
	remaining := *fields[0].Value
	complete := true
	for _, m := range fields[1:] {
		if m.Value == nil {
			complete = false
			continue
		}
		if *m.Value > remaining {
			return "Inconsistent"
		}
		remaining -= *m.Value
	}
	if !complete {
		return "Partial"
	}
	if remaining != 0 {
		return "Inconsistent"
	}
	return "Reported"
}

func (r moduleEvidenceReport) ApplicationRows() []moduleEvidenceRow {
	var rows []moduleEvidenceRow
	for _, row := range r.Modules {
		if row.Outcomes != nil {
			rows = append(rows, row)
		}
	}
	return rows
}

func (row moduleEvidenceRow) OutcomeTitle() string {
	switch row.Name {
	case "api_fortress":
		return "API Fortress"
	case "injection_shield":
		return "Injection Shield"
	case "llm_firewall":
		return "LLM Firewall"
	}
	return "Application"
}

func (s evidenceSource) HasValues() bool {
	return slices.ContainsFunc(s.Metrics, func(m evidenceMetric) bool { return m.Value != nil })
}

func (r moduleEvidenceReport) writeOutcomes(w io.Writer) {
	rows := r.ApplicationRows()
	if len(rows) == 0 {
		return
	}
	fmt.Fprintln(w, "\nApplication outcomes")
	fmt.Fprintln(w, "The application reports these results. Blocking is not independently verified.")
	fmt.Fprintln(w, "A dash means missing or unreconciled. The last three rows are diagnostics.")
	for _, row := range rows {
		fmt.Fprintf(w, "\n%s  /  %s\n", row.OutcomeTitle(), row.Outcomes.State)
		if row.Outcomes.HasValues() {
			for _, m := range row.Outcomes.Metrics {
				fmt.Fprintf(w, "  %-25s %s\n", m.Label, m.Text())
			}
		}
	}
}
