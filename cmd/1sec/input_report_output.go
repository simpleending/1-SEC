package main

import (
	"bufio"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/reportstyle"
)

var reportStyle = reportstyle.Markup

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

// A detailed export lists contributors. The counts projection only increments
// integers. Both use exactly the same rules for membership.
type engineLabels []string

type moduleGroups[T any] struct {
	Sampled, WithGaps, Empty, Off         T
	Unmeasured, Overdue, Unknown, Changed T
}

type moduleSummary struct {
	Module, Limit string
	moduleGroups[engineLabels]
}

// summarizeInputs emits the fixed catalog order even for a missing snapshot.
func groupModule[T any](engines []engineInputs, index int, add func(T, string) T) moduleGroups[T] {
	var g moduleGroups[T]
	for i := range engines {
		s := &engines[i]
		v := &s.Modules[index]
		switch {
		case v.State == "off":
			g.Off = add(g.Off, s.Label)
		case v.State == "empty":
			g.Empty = add(g.Empty, s.Label)
		case v.Samples == nil:
			g.Unmeasured = add(g.Unmeasured, s.Label)
		default:
			g.Sampled = add(g.Sampled, s.Label)
			if v.Gaps != nil && *v.Gaps > 0 {
				g.WithGaps = add(g.WithGaps, s.Label)
			}
		}
		switch v.Timing {
		case "overdue":
			g.Overdue = add(g.Overdue, s.Label)
		case "unknown":
			g.Unknown = add(g.Unknown, s.Label)
		}
		if v.Previous != nil {
			g.Changed = add(g.Changed, s.Label)
		}
	}
	return g
}

func (r inputReport) ByModule() []moduleSummary {
	if len(r.Engines) < 2 {
		return nil
	}
	add := func(dst engineLabels, label string) engineLabels { return append(dst, label) }
	out := make([]moduleSummary, len(r.Engines[0].Modules))
	for i, row := range r.Engines[0].Modules {
		out[i] = moduleSummary{
			Module: row.Module, Limit: row.Limit,
			moduleGroups: groupModule(r.Engines, i, add),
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

// Each filter counts a module once per engine. First is the zero-based
// engine anchor in the same order as the detailed tables.
type inputMatches struct {
	Rows, Engines, First    int
	TotalRows, TotalEngines int
}

func (m *inputMatches) add(rows, total int) {
	if rows > 0 {
		if m.Engines == 0 {
			m.First = m.TotalEngines
		}
		m.Engines++
		m.Rows += rows
	}
	m.TotalRows += total
	m.TotalEngines++
}

type inputFilterSummary struct {
	All, Review, Changes, Gaps, Both inputMatches
}

func (r inputReport) FilterSummary() inputFilterSummary {
	var f inputFilterSummary
	for i := range r.Engines {
		s := &r.Engines[i]
		n := len(s.Modules)
		f.All.add(n, n)
		f.Review.add(s.ReviewCount(), n)
		f.Gaps.add(s.WithGaps, n)
		if r.Comparison != nil {
			changed := 0
			if s.Comparison != nil && s.Comparison.Changed != nil {
				changed = *s.Comparison.Changed
			}
			f.Changes.add(changed, n)
			f.Both.add(s.ChangedWithGaps(), n)
		}
	}
	return f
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

func (row inputRow) HasGaps() bool { return row.Gaps != nil && *row.Gaps > 0 }

func (s engineInputs) ChangedWithGaps() int {
	count := 0
	for _, m := range s.Modules {
		if m.Previous != nil && m.HasGaps() {
			count++
		}
	}
	return count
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
		if err := r.writeCSV(w); err != nil {
			return err
		}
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
				if m.HasGaps() {
					fmt.Fprintf(w, "  Gaps since start: %d of %d samples\n", *m.Gaps, *m.Samples)
					m.GapCounts.write(w, "    By reason: ")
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

// Keep a single row even for a paired report with 512 module rows. The
// destination buffer coalesces writes and the CSV writer reports flush errors.
func (r inputReport) writeCSV(dst io.Writer) error {
	w := csv.NewWriter(dst)
	headers := []string{
		"label", "snapshot_utc", "module", "state", "age", "limit", "timing", "samples",
		"gaps", "other_entries", "advice", "roster", "snapshot_timing", "snapshot_age", "as_of", "max_age",
	}
	if r.Comparison != nil {
		headers = append(headers, "previous_as_of", "previous_unlisted", "comparison",
			"previous_snapshot_utc", "previous_snapshot_timing", "previous_state", "previous_timing")
	}
	if err := w.Write(headers); err != nil {
		return err
	}
	row := make([]string, 0, len(headers))
	for _, s := range r.Engines {
		var prev engineComparison
		if s.Comparison != nil {
			prev = *s.Comparison
		}
		for _, m := range s.Modules {
			row = append(row[:0], s.Label, s.Snapshot, m.Module, m.State, m.Age, m.Limit, m.Timing,
				inputNumber(m.Samples), inputNumber(m.Gaps), strconv.Itoa(s.Other), m.Advice,
				s.Roster, s.Freshness, s.SnapshotAge, r.AsOf, r.MaxAge)
			if c := r.Comparison; c != nil {
				var prior priorInput
				if m.Previous != nil {
					prior = *m.Previous
				}
				row = append(row, c.PreviousAsOf, strconv.Itoa(c.PreviousUnlisted), prev.Status,
					prev.PreviousSnapshot, prev.PreviousTiming, prior.State, prior.Timing)
			}
			for i, cell := range row {
				row[i] = csvCell(cell)
			}
			if err := w.Write(row); err != nil {
				return err
			}
		}
	}
	w.Flush()
	return w.Error()
}
