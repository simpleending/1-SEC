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

type metricPanel struct {
	metricRanges
	Name, Unit string
	Rows       []profileRow
}

type profileRow struct {
	Module, Profile string
	Inputs          int
	Mixed           bool
	Clock           string
	metricChange
}

type comparisonPage struct {
	*comparison
	Panels      []metricPanel
	ReviewCount int
}

func (c *comparison) page() comparisonPage {
	page := comparisonPage{comparison: c}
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
		if row.Mixed || row.Clock != "" {
			page.ReviewCount++
		}
		for i, m := range p.Metrics {
			row.metricChange = m
			page.Panels[i].Rows = append(page.Panels[i].Rows, row)
		}
	}
	return page
}

func (c comparison) writeHTML(dst io.Writer) error {
	page, err := template.New("comparison").Funcs(template.FuncMap{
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
		"count": func(n int) string {
			if n < 1000 {
				return strconv.Itoa(n)
			}
			return fmt.Sprintf("%d,%03d", n/1000, n%1000)
		},
	}).Parse(reportstyle.Markup + comparisonHTML)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(dst, 16<<10)
	if err = page.Execute(w, c.page()); err != nil {
		return err
	}
	return w.Flush()
}
