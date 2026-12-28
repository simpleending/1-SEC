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

//go:embed input_report.html
var inputHTML string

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
		if m.Advice != "" {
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
			if m.attention() == flag {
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
		page, err := template.New("report").Parse(inputHTML)
		if err != nil {
			return err
		}
		if err := page.Execute(w, r); err != nil {
			return err
		}
	case "csv":
		headers := []string{"label", "snapshot_utc", "module", "state", "age", "limit", "timing", "samples", "gaps", "other_entries", "advice", "roster", "snapshot_timing", "snapshot_age", "as_of", "max_age"}
		var rows [][]string
		for _, s := range r.Engines {
			for _, m := range s.Modules {
				rows = append(rows, []string{s.Label, s.Snapshot, m.Module, m.State, m.Age, m.Limit, m.Timing, inputNumber(m.Samples), inputNumber(m.Gaps), strconv.Itoa(s.Other), m.Advice, s.Roster, s.Freshness, s.SnapshotAge, r.AsOf, r.MaxAge})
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
		for _, s := range r.Engines {
			fmt.Fprintf(w, "\n%s   %s\n", s.Label, s.Snapshot)
			if s.Roster != "unset" {
				fmt.Fprintf(w, "Roster %s | snapshot %s\n", s.Roster, strings.TrimSpace(s.Freshness+" "+s.SnapshotAge))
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
