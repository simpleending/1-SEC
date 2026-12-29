package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/reportstyle"
)

//go:embed comparison.html
var comparisonHTML string

//go:embed summary.html
var summaryHTML string

//go:embed scope.html
var scopeHTML string

type metricPanel struct {
	metricRanges
	Name, Unit     string
	Rows           []profileRow
	HigherReviewed int
}

func (p metricPanel) HiddenHigher() int { return p.Higher - p.HigherReviewed }

type profileRow struct {
	Module, Profile string
	Inputs          int
	Mixed           bool
	Clock           string
	metricChange
}

type comparisonPage struct {
	Shared []sharedOutcome
	*comparison
	Coverage    caseCoverage
	Panels      []metricPanel
	ReviewCount int
}

func (c *comparison) page() comparisonPage {
	page := comparisonPage{comparison: c, Coverage: c.coverage, Shared: c.shared}
	for _, counts := range c.RangeCounts {
		panel := metricPanel{metricRanges: counts}
		switch counts.Metric {
		case "p50_ns", "p95_ns", "p99_ns":
			panel.Name, panel.Unit = counts.Metric[:3], "Latency in nanoseconds"
		case "batch_bytes":
			panel.Name, panel.Unit = "Bytes", "Allocated bytes per batch"
		case "batch_allocs":
			panel.Name, panel.Unit = "Allocations", "Allocations per batch"
		}
		page.Panels = append(page.Panels, panel)
	}
	// Use the same range decisions as the text and JSON reports. A profile
	// with both a tradeoff and a clock-limited metric counts only once.
	mixed := make(map[series]bool, len(c.MixedProfiles))
	for _, p := range c.MixedProfiles {
		mixed[series{p.Module, p.Profile}] = true
	}
	for _, p := range c.Profiles {
		row := profileRow{Module: p.Module, Profile: p.Profile, Inputs: p.BatchInputs, Mixed: mixed[series{p.Module, p.Profile}]}
		var limited []string
		for i, m := range p.Metrics {
			if m.Ranges == "clock" {
				limited = append(limited, page.Panels[i].Name)
			}
		}
		row.Clock = strings.Join(limited, "/")
		review := row.Mixed || row.Clock != ""
		if review {
			page.ReviewCount++
		}
		for i, m := range p.Metrics {
			row.metricChange = m
			panel := &page.Panels[i]
			panel.Rows = append(panel.Rows, row)
			if review && m.Ranges == "higher" {
				panel.HigherReviewed++
			}
		}
	}
	return page
}

func (c comparison) writeHTML(dst io.Writer) error {
	return renderBenchmarkHTML(dst, comparisonHTML, c.page(), template.FuncMap{
		"percent": func(m profileRow) string {
			if m.Percent == nil {
				return "—"
			}
			return m.percentLabel() + "%"
		},
		"delta": func(n int64) string {
			if n == 0 {
				return "0"
			}
			return fmt.Sprintf("%+d", n)
		},
	})
}

func (s summary) writeHTML(dst io.Writer) error {
	page := struct {
		summary
		Exceptions                    int
		Coverage                      caseCoverage
		LimitedProfiles, ProfileCount int
		Wide                          bool
	}{summary: s, Coverage: s.coverage(), LimitedProfiles: s.limitedProfiles(), ProfileCount: 2 * len(s.Modules)}
	for _, m := range s.Modules {
		// p99 bounds both lower percentiles. Show large values in full
		// instead of splitting a single number across lines on phones.
		if max(m.Spread.P99NS, m.Repeat.P99NS, m.Spread.ClockNS, m.Repeat.ClockNS) >= 1_000_000 {
			page.Wide = true
		}
		if m.UnexpectedFlags > 0 || m.WarningMissing > 0 {
			page.Exceptions++
		}
	}
	return renderBenchmarkHTML(dst, summaryHTML, page, template.FuncMap{
		"profiles": func(m moduleResult) []timing { return []timing{m.Spread, m.Repeat} },
	})
}

func renderBenchmarkHTML(dst io.Writer, markup string, data any, funcs template.FuncMap) error {
	funcs["count"] = func(n int) string {
		if n < 1000 {
			return strconv.Itoa(n)
		}
		return fmt.Sprintf("%d,%03d", n/1000, n%1000)
	}
	page, err := template.New("benchmark").Funcs(funcs).Parse(reportstyle.Markup + scopeHTML + markup)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(dst, 16<<10)
	if err = page.Execute(w, data); err != nil {
		return err
	}
	return w.Flush()
}
