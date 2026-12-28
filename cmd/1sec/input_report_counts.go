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
)

//go:embed input_counts.html
var inputCountsHTML string

// Only this projection reaches the summary renderers. Do not pass a full
// report (even as hidden HTML) or populate names from supplied module IDs.
type inputCounts struct {
	Engines  int            `json:"engines"`
	Received int            `json:"received"`
	Missing  *int           `json:"missing"`
	Unlisted *int           `json:"unlisted"`
	Compared *int           `json:"compared_engines"`
	Modules  []moduleCounts `json:"modules"`
}

type moduleCounts struct {
	Module     string `json:"module"`
	Sampled    int    `json:"sampled"`
	WithGaps   int    `json:"with_gaps"`
	Empty      int    `json:"empty"`
	Off        int    `json:"off"`
	Unmeasured int    `json:"unmeasured"`
	Limit      string `json:"limit,omitempty"`
	Overdue    *int   `json:"overdue"`
	Unknown    *int   `json:"timing_unknown"`
	Changed    *int   `json:"changed_engines"`
}

func (r inputReport) counts() inputCounts {
	c := inputCounts{Engines: len(r.Engines), Received: r.Received}
	if r.Expected > 0 {
		c.Missing = &r.Missing
		c.Unlisted = &r.Unlisted
	}
	if r.Comparison != nil {
		c.Compared = &r.Comparison.Compared
	}
	if len(r.Engines) == 0 {
		c.Modules = []moduleCounts{}
		return c
	}
	count := func(n int, _ string) int { return n + 1 }
	c.Modules = make([]moduleCounts, len(r.Engines[0].Modules))
	for i, row := range r.Engines[0].Modules {
		g := groupModule(r.Engines, i, count)
		m := moduleCounts{
			Module: row.Module, Limit: row.Limit,
			Sampled: g.Sampled, WithGaps: g.WithGaps,
			Empty: g.Empty, Off: g.Off, Unmeasured: g.Unmeasured,
		}
		if row.Limit != "" {
			m.Overdue, m.Unknown = &g.Overdue, &g.Unknown
		}
		if c.Compared != nil && *c.Compared > 0 {
			m.Changed = &g.Changed
		}
		c.Modules[i] = m
	}
	return c
}

// A measured zero must survive all formats. A missing limit, roster or
// ordered pair cannot support a numeric claim.
func countText(n *int, unavailable string) string {
	if n == nil {
		return unavailable
	}
	return strconv.Itoa(*n)
}

func writeModuleCounts(dst io.Writer, r inputReport, format string) error {
	c := r.counts()
	switch format {
	case "json":
		return json.NewEncoder(dst).Encode(c)
	case "csv":
		return c.writeCSV(dst)
	case "html", "table":
		w := bufio.NewWriterSize(dst, 16<<10)
		if format == "html" {
			page, err := template.New("counts").Funcs(template.FuncMap{
				"count":    countText,
				"positive": func(n *int) bool { return n != nil && *n > 0 },
			}).Parse(reportStyle + inputCountsHTML)
			if err != nil {
				return err
			}
			if err = page.Execute(w, c); err != nil {
				return err
			}
		} else {
			c.writeTable(w)
		}
		return w.Flush()
	default:
		return fmt.Errorf("invalid module count format")
	}
}

func (c inputCounts) writeCSV(dst io.Writer) error {
	w := csv.NewWriter(dst)
	header := []string{
		"module", "engines", "received", "missing", "unlisted",
		"sampled", "with_gaps", "empty", "off", "unmeasured",
		"limit", "overdue", "timing_unknown", "compared_engines", "changed_engines",
	}
	if err := w.Write(header); err != nil {
		return err
	}
	for _, m := range c.Modules {
		// The only nonnumeric cells are fixed catalog IDs and parsed durations.
		row := []string{
			m.Module, strconv.Itoa(c.Engines), strconv.Itoa(c.Received), countText(c.Missing, ""), countText(c.Unlisted, ""),
			strconv.Itoa(m.Sampled), strconv.Itoa(m.WithGaps), strconv.Itoa(m.Empty), strconv.Itoa(m.Off), strconv.Itoa(m.Unmeasured),
			m.Limit, countText(m.Overdue, ""), countText(m.Unknown, ""), countText(c.Compared, ""), countText(m.Changed, ""),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func (c inputCounts) writeTable(w io.Writer) {
	fmt.Fprintf(w, "Module inputs | Engines   %d | Snapshots received   %d\n", c.Engines, c.Received)
	if c.Missing != nil {
		fmt.Fprintf(w, "Roster   %d missing | %d unlisted\n", *c.Missing, *c.Unlisted)
	}
	if c.Compared != nil {
		fmt.Fprintf(w, "Ordered snapshot pairs   %d\n", *c.Compared)
	}
	fmt.Fprintln(w, "Counts are engines per module. Gaps are included in sampled.")
	const line = "%-20s %7v %4v %5v %3v %10v %4v %7v %7v\n"
	fmt.Fprintf(w, line, "Module", "Sampled", "Gaps", "Empty", "Off", "Unmeasured", "Late", "Unknown", "Changed")
	for _, m := range c.Modules {
		fmt.Fprintf(w, line, m.Module, m.Sampled, m.WithGaps, m.Empty, m.Off, m.Unmeasured,
			countText(m.Overdue, "-"), countText(m.Unknown, "-"), countText(m.Changed, "-"))
		if m.Limit != "" {
			fmt.Fprintf(w, "  Receipt limit %s\n", m.Limit)
		}
	}
	fmt.Fprintln(w, "Late and Unknown refer to receipt timing. A dash means no limit or pair.")
	fmt.Fprintln(w, "Changed counts engines with a state or timing change across an ordered pair.")
	fmt.Fprintln(w, "Input receipts alone cannot verify execution or protection.")
}
