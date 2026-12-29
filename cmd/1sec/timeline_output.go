package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
)

//go:embed timeline.html
var timelineHTML string

func runTimeline(args []string, src io.Reader, dst io.Writer) error {
	fs := flag.NewFlagSet("correlator timeline", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "table", "table, json or html")
	asJSON := fs.Bool("json", false, "Output the projected timeline as JSON")
	out := fs.String("output", "", "New file only")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return fmt.Errorf("use 1sec correlator timeline [--format table|json|html] [--output new-file] with saved JSON on stdin")
	}
	if *asJSON {
		*format = "json"
	}
	switch *format {
	case "json", "table", "html":
	default:
		return fmt.Errorf("timeline format must be table, json or html")
	}
	r, err := readTimeline(src)
	if err != nil {
		return err
	}
	// Materialize before opening a file. Only a complete report can be
	// delivered, and named destinations always use the no-clobber path.
	var buf bytes.Buffer
	if err := renderTimeline(&buf, r, *format); err != nil {
		return err
	}
	if *out == "" || *out == "-" {
		_, err = buf.WriteTo(dst)
		return err
	}
	return deliverAlertReport(*out, true, func(w io.Writer) { _, _ = w.Write(buf.Bytes()) })
}

func renderTimeline(w io.Writer, r timelineReport, format string) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(r)
	case "html":
		tpl, err := template.New("review").Parse(reportStyle + timelineHTML)
		if err != nil {
			return err
		}
		return tpl.Execute(w, r)
	case "table":
		out := &alertReportWriter{dst: w}
		fmt.Fprintln(out, "1-SEC / ALERT TIMELINE")
		fmt.Fprintln(out, r.Notice)
		fmt.Fprintf(out, "Alerts %d | Groups %d | Across engines %d | Unresolved references %d\n", len(r.Alerts), len(r.Groups), r.CrossEngine, r.Unresolved)
		for _, s := range r.Sources {
			fmt.Fprintf(out, "  %s / %s   %d supplied", s.Scope, s.Engine, s.Rows)
			if s.NotShown > 0 {
				fmt.Fprintf(out, "   %d explicitly omitted", s.NotShown)
			}
			fmt.Fprintln(out)
			if r.ReviewNotice != "" {
				fmt.Fprintln(out, "    "+s.JournalText())
			}
		}
		if r.ReviewNotice != "" {
			fmt.Fprintln(out, "\nReview evidence")
			fmt.Fprintln(out, r.ReviewNotice)
			for _, scope := range r.ReviewScopes {
				fmt.Fprintf(out, "  %s  %s\n    %s\n", scope.Scope, scope.Summary(), scope.Breakdown())
				for _, gap := range scope.Gaps {
					fmt.Fprintf(out, "    %d  %s\n", gap.Alerts, gap.Reason.Text())
				}
				for _, m := range scope.WithAlerts() {
					fmt.Fprintf(out, "    %s  %s\n      %s\n", m.Title(), m.Summary(), m.Breakdown())
					for _, gap := range m.Gaps {
						fmt.Fprintf(out, "      %d  %s\n", gap.Alerts, gap.Reason.Text())
					}
					if m.Disputed > 0 {
						fmt.Fprintf(out, "      Disputed rows %v\n", m.DisputedRows)
					}
				}
			}
		}
		if len(r.Groups) == 0 {
			fmt.Fprintln(out, "No shared event references in these pages.")
		}
		for _, g := range r.Groups {
			fmt.Fprintf(out, "\nGroup %d | %s | Engines %d\n  Event %s\n", g.Number, g.Scope, g.EngineCount, g.Reference)
			for _, m := range g.Members {
				fmt.Fprintf(out, "  #%d  %s  %s\n", m.Row, r.Alerts[m.Row-1].Engine, m.Role)
			}
		}
		for _, a := range r.Alerts {
			fmt.Fprintf(out, "\n#%d  %s  %s / %s\n  %s  %s  %s\n  Alert %s\n", a.Row, a.At, a.Scope, a.Engine, a.Module, a.Severity, a.Status, a.ID)
			if a.ObservationOnly {
				fmt.Fprintln(out, "  Observation only")
			}
			if a.Decision != nil {
				fmt.Fprintln(out, "  "+a.Decision.Text())
			} else if a.ReviewGap != "" {
				fmt.Fprintln(out, "  "+a.ReviewGap.Text()+".")
			}
			if a.Advisory {
				fmt.Fprintln(out, "  "+a.AdvisorySummary())
			}
			for _, from := range a.ReferencedBy {
				fmt.Fprintf(out, "  Referenced by #%d\n", from)
			}
			if a.Outcome != "" {
				fmt.Fprintf(out, "  Application outcome  %s\n", a.Outcome)
			}
			if len(a.Groups) > 0 {
				fmt.Fprintf(out, "  Groups %v\n", a.Groups)
			}
			for _, ref := range a.Related {
				if ref.Row > 0 {
					fmt.Fprintf(out, "  Local alert #%d\n", ref.Row)
				} else {
					fmt.Fprintf(out, "  Missing local alert %s\n", ref.ID)
				}
			}
			if a.Unresolved > 0 {
				fmt.Fprintf(out, "  Unresolved references  %d\n", a.Unresolved)
			}
		}
		return out.err
	default:
		return fmt.Errorf("unknown timeline format")
	}
}

func (a timelineAlert) AdvisorySummary() string {
	count := "unknown"
	if a.Addresses != nil {
		count = fmt.Sprint(*a.Addresses)
	}
	resolved := 0
	for _, ref := range a.Related {
		if ref.Row != 0 {
			resolved++
		}
	}
	return fmt.Sprintf("Reported addresses: %s. Local alert IDs found: %d of %d supplied.", count, resolved, len(a.Related))
}

func (a timelineAlert) Review() bool {
	return (a.Decision != nil && a.Decision.State != "matched") || a.Advisory || len(a.Groups) > 0 || len(a.ReferencedBy) > 0 || len(a.Related) > 0 || a.Outcome != "" || a.Unresolved > 0
}

func (r timelineReport) ReviewRows() int {
	n := 0
	for _, a := range r.Alerts {
		if a.Review() {
			n++
		}
	}
	return n
}
