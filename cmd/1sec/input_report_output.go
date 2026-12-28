package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
)

//go:embed report_style.html
var reportStyle string

//go:embed input_report.html
var inputHTML string

// The compact module map describes the latest snapshot. A change back to
// timely receipt still appears in the comparison, but is not a current gap.
func (row inputRow) Mark() string {
	switch {
	case row.State == "off":
		return "idle"
	case row.Samples == nil:
		return "none"
	case row.Advice != "":
		return "check"
	default:
		return "sampled"
	}
}

// Module summaries use only the saved rows. Keep the labels behind each
// count so readers can see which engines contributed, even on paper.
type engineLabels []string

type moduleSummary struct {
	Module, Limit                 string
	Sampled, WithGaps, Empty, Off engineLabels
	Unmeasured, Overdue, Unknown  engineLabels
	Changed                       engineLabels
}

// summarizeInputs emits each built-in once, in catalog order, even for
// a missing snapshot. A gap is a subset of sampled, not a fifth state.
func (r inputReport) ByModule() []moduleSummary {
	if len(r.Engines) < 2 {
		return nil
	}
	return r.moduleGroups()
}

// Unlike the expandable overview, a counts export also supports one engine.
func (r inputReport) moduleGroups() []moduleSummary {
	if len(r.Engines) == 0 {
		return nil
	}
	out := make([]moduleSummary, len(r.Engines[0].Modules))
	for i, row := range r.Engines[0].Modules {
		m := &out[i]
		m.Module, m.Limit = row.Module, row.Limit
		for _, s := range r.Engines {
			v := s.Modules[i]
			switch {
			case v.State == "off":
				m.Off = append(m.Off, s.Label)
			case v.State == "empty":
				m.Empty = append(m.Empty, s.Label)
			case v.Samples == nil:
				m.Unmeasured = append(m.Unmeasured, s.Label)
			default:
				m.Sampled = append(m.Sampled, s.Label)
				if v.Gaps != nil && *v.Gaps > 0 {
					m.WithGaps = append(m.WithGaps, s.Label)
				}
			}
			switch v.Timing {
			case "overdue":
				m.Overdue = append(m.Overdue, s.Label)
			case "unknown":
				m.Unknown = append(m.Unknown, s.Label)
			}
			if v.Previous != nil {
				m.Changed = append(m.Changed, s.Label)
			}
		}
	}
	return out
}

type inputTotals struct{ SampledRows, GapRows, LateRows, Limits, Unmeasured int }

func (r inputReport) Totals() inputTotals {
	var totals inputTotals
	for _, s := range r.Engines {
		totals.SampledRows += s.Sampled
		totals.GapRows += s.WithGaps
		totals.LateRows += s.Overdue
		totals.Limits += s.Expected
		totals.Unmeasured += s.Unmeasured
	}
	return totals
}

func (s engineInputs) summary() string {
	if s.Expected == 0 {
		return "No receipt limits set"
	}
	return fmt.Sprintf("%d overdue | %d unknown | %d expected", s.Overdue, s.Unknown, s.Expected)
}

func inputNumber(n *uint64) string {
	if n == nil {
		return ""
	}
	return strconv.FormatUint(*n, 10)
}

func (row inputRow) interval() string {
	if row.Age == "" {
		return "unknown"
	}
	return row.Age
}

func (row inputRow) attention() bool {
	return row.Timing == "overdue" || row.Timing == "unknown"
}

func (s engineInputs) ReviewCount() int {
	count := 0
	for _, m := range s.Modules {
		if m.Advice != "" || m.Previous != nil {
			count++
		}
	}
	return count
}

// Table and HTML put overdue and unmeasurable expectations first. Machine
// formats keep catalog order even when timing changes on a later snapshot.
func (s engineInputs) Prioritized() []inputRow {
	rows := make([]inputRow, 0, len(s.Modules))
	for _, flag := range []bool{true, false} {
		for _, m := range s.Modules {
			if (m.attention() || m.Previous != nil) == flag {
				rows = append(rows, m)
			}
		}
	}
	return rows
}

func inputFormat(name string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(name)); v {
	case "table", "csv", "json", "html":
		return v, nil
	default:
		return "", fmt.Errorf("input report format must be table, csv, json or html")
	}
}

// Coalesce template fragments and table cells before writing to a file
// or a terminal. Always return the first write or flush failure.
func writeInputReport(dst io.Writer, r inputReport, format string) error {
	if format == "json" {
		return json.NewEncoder(dst).Encode(r)
	}
	w := bufio.NewWriterSize(dst, 32<<10)
	switch format {
	case "html":
		page, err := template.New("report").Parse(reportStyle + inputHTML)
		if err != nil {
			return err
		}
		if err := page.Execute(w, r); err != nil {
			return err
		}
	case "csv":
		headers := []string{"label", "snapshot_utc", "module", "state", "age", "limit", "timing", "samples", "gaps", "other_entries", "advice", "roster", "snapshot_timing", "snapshot_age", "as_of", "max_age"}
		if r.Comparison != nil {
			headers = append(headers, "previous_as_of", "previous_unlisted", "comparison", "previous_snapshot_utc", "previous_snapshot_timing", "previous_state", "previous_timing")
		}
		var rows [][]string
		for _, s := range r.Engines {
			for _, m := range s.Modules {
				row := []string{s.Label, s.Snapshot, m.Module, m.State, m.Age, m.Limit, m.Timing, inputNumber(m.Samples), inputNumber(m.Gaps), strconv.Itoa(s.Other), m.Advice, s.Roster, s.Freshness, s.SnapshotAge, r.AsOf, r.MaxAge}
				if c := r.Comparison; c != nil {
					var prev engineComparison
					if s.Comparison != nil {
						prev = *s.Comparison
					}
					var prior priorInput
					if m.Previous != nil {
						prior = *m.Previous
					}
					row = append(row, c.PreviousAsOf, strconv.Itoa(c.PreviousUnlisted), prev.Status, prev.PreviousSnapshot, prev.PreviousTiming, prior.State, prior.Timing)
				}
				rows = append(rows, row)
			}
		}
		writeCSV(w, headers, rows)
	case "table":
		fmt.Fprintln(w, r.Scope)
		if r.Expected > 0 {
			fmt.Fprintf(w, "Fleet   %d expected | %d received | %d missing | %d unlisted\n", r.Expected, r.Received, r.Missing, r.Unlisted)
			if r.MaxAge != "" {
				fmt.Fprintf(w, "Snapshots at %s   limit %s | %d overdue | %d clocks unknown\n", r.AsOf, r.MaxAge, r.Late, r.ClockUnknown)
			}
		}
		if c := r.Comparison; c != nil {
			fmt.Fprintf(w, "Previous period   %s | %d unlisted\n", c.PreviousAsOf, c.PreviousUnlisted)
			fmt.Fprintf(w, "Expected engines   %d compared | %d newly missing | %d now received\n", c.Compared, c.NewlyMissing, c.NowReceived)
			fmt.Fprintf(w, "  %d still missing | %d without verified order\n", c.StillMissing, c.Unordered)
			fmt.Fprintf(w, "Snapshots   %d newly overdue | %d back within limit\n", c.NewlyOverdue, c.BackWithin)
			fmt.Fprintf(w, "Module rows with state or timing changes   %d\n", c.Changed)
		}
		for _, s := range r.Engines {
			fmt.Fprintf(w, "\n%s   %s\n", s.Label, s.Snapshot)
			if s.Roster != "unset" {
				fmt.Fprintf(w, "Roster %s | snapshot %s\n", s.Roster, strings.TrimSpace(s.Freshness+" "+s.SnapshotAge))
			}
			if p := s.Comparison; p != nil {
				fmt.Fprintf(w, "Previous snapshot   %s | %s\n", p.PreviousSnapshot, p.PreviousTiming)
				fmt.Fprintln(w, p.Description())
			}
			fmt.Fprintf(w, "Receipt windows   %s\n", s.summary())
			fmt.Fprintf(w, "Modules   %d sampled (%d with gaps) | %d empty | %d off | %d unmeasured\n", s.Sampled, s.WithGaps, s.Empty, s.Off, s.Unmeasured)
			if s.Other != 0 {
				fmt.Fprintf(w, "Outside the built-in catalog: %d entries\n", s.Other)
			}
			fmt.Fprintf(w, "%-20s %-13s %-9s %s\n", "Module", "Last input", "Timing", "Age / limit")
			for _, m := range s.Prioritized() {
				limit := m.Limit
				if limit == "" {
					limit = "-"
				}
				fmt.Fprintf(w, "%-20s %-13s %-9s %s / %s\n", m.Module, m.State, m.Timing, m.interval(), limit)
				if prior := m.Previous; prior != nil {
					fmt.Fprintf(w, "  Previously %s / %s\n", prior.State, prior.Timing)
				}
				if m.Gaps != nil && *m.Gaps > 0 {
					fmt.Fprintf(w, "  Gaps since start: %d of %d samples\n", *m.Gaps, *m.Samples)
				}
				if m.Advice != "" {
					fmt.Fprintln(w, "  "+m.Advice)
				}
			}
		}
	default:
		return fmt.Errorf("invalid input report format")
	}
	return w.Flush()
}
