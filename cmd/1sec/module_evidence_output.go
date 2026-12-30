package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/reportfile"
)

//go:embed module_evidence.html
var moduleEvidenceHTML string

func runModuleEvidence(args []string, src io.Reader, dst io.Writer) error {
	fs := flag.NewFlagSet("modules evidence", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "table", "table, json or html")
	compare := fs.Bool("compare", false, "compare two saved replies from stdin, baseline first")
	gapCounts := fs.Bool("gap-counts", false, "show Runtime Watcher gap indicators with --compare")
	var required evidenceRequirements
	fs.Func("require", "require a reported enabled module, readable section or numeric field", required.add)
	asJSON := fs.Bool("json", false, "output JSON")
	output := fs.String("output", "", "new report file")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errors.New("usage: 1sec modules evidence [--compare [--gap-counts]] [--require all-enabled|all-sections|keep-baseline|ID|ID.SECTION|FIELD] [--format table|json|html] [--json] [--output new-file] < modules.json")
	}
	if required[requireBaselineKey] && !*compare {
		return errors.New("--require keep-baseline requires --compare and two saved module replies")
	}
	if *gapCounts && !*compare {
		return errors.New("--gap-counts requires --compare and two saved module replies")
	}
	mode := strings.ToLower(strings.TrimSpace(*format))
	if mode != "table" && mode != "json" && mode != "html" {
		return errors.New("module evidence format must be table, json or html")
	}
	if *asJSON {
		mode = "json"
	}
	if *compare {
		pair, err := readModuleComparison(src, *gapCounts, required)
		if err != nil {
			return err
		}
		return reportfile.WriteNew(*output, dst, func(w io.Writer) error { return pair.write(w, mode) })
	}
	r, err := readModuleEvidence(src)
	if err != nil {
		return err
	}
	if err := required.check(&r, "saved reply"); err != nil {
		return err
	}
	return reportfile.WriteNew(*output, dst, func(w io.Writer) error { return r.write(w, mode) })
}

func (m evidenceMetric) Text() string {
	if m.Value == nil {
		return "—"
	}
	return strconv.FormatUint(*m.Value, 10)
}

func (m evidenceMetric) Gap() bool {
	return m.Value != nil && *m.Value != 0 && m.isGapIndicator()
}

func (m evidenceMetric) isGapIndicator() bool {
	switch m.Key {
	case "unreadable", "dropped_starts", "command_line_unknown", "failed_polls", "loss_signals":
		return true
	}
	return false
}

// Keep the saved JSON status compatible. Human-readable reports distinguish
// a nonempty subset from a full set of mapped sections.
func (row moduleEvidenceRow) DisplayStatus() string {
	if len(row.Sections) > 0 && len(row.Gaps) > 0 {
		return "Partial"
	}
	return row.Status
}

func (gap evidenceGap) Label() string {
	return gap.Key + " (" + strings.ReplaceAll(gap.Reason, "_", " ") + ")"
}

func (s evidenceSummary) Text() string {
	if s.Total == 0 {
		return "No enabled built-ins with mapped sections."
	}
	return fmt.Sprintf("%d of %d mapped sections readable", s.Readable, s.Total)
}

func (r moduleEvidenceReport) RuntimeNotice() string {
	for _, row := range r.Modules {
		if row.Name != "runtime_watcher" {
			continue
		}
		switch row.Status {
		case "Missing":
			return "Runtime Watcher is missing from this reply."
		case "Disabled":
			return "Runtime Watcher is disabled in this reply. Saved details are hidden."
		}
		if !slices.Contains(row.Sections, "process_monitor") {
			return "No readable process monitor section. Kernel notification status is unknown."
		}
	}
	return ""
}

func (r moduleEvidenceReport) write(dst io.Writer, mode string) error {
	if mode == "json" {
		return json.NewEncoder(dst).Encode(r)
	}
	w := bufio.NewWriterSize(dst, 16<<10)
	if mode == "html" {
		page, err := template.New("evidence").Funcs(template.FuncMap{
			"names": func(keys []string) string { return strings.ReplaceAll(strings.Join(keys, ", "), "_", " ") },
			"words": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
		}).Parse(reportStyle + moduleEvidenceHTML)
		if err != nil {
			return err
		}
		if err := page.Execute(w, r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(w, "1-SEC  /  Saved module evidence\n%d/%d built-ins listed, %d with details, %d disabled, %d outside catalog\n", r.Received, len(r.Modules), r.WithDetails, r.Disabled, r.Outside)
		fmt.Fprintln(w, r.Summary.Text())
		if notice := r.RuntimeNotice(); notice != "" {
			fmt.Fprintln(w, "\n"+notice)
		} else {
			fmt.Fprintln(w, "\nRuntime Watcher  /  — means missing or invalid. Zero can be a default.")
			for i, s := range []evidenceSource{r.Monitor, r.Kernel} {
				fmt.Fprintf(w, "\n%s: %s\n", []string{"Process monitor (overall)", "Linux kernel notifications"}[i], s.State)
				for _, m := range s.Metrics {
					fmt.Fprintf(w, "  %-25s %s\n", m.Label, m.Text())
				}
			}
			fmt.Fprintln(w, "\nThe overall state includes kernel issues. Polling can miss brief activity.")
			fmt.Fprintln(w, "Notifications can prompt extra polls. They do not count process starts.")
			if r.Kernel.State == "Not reported" {
				fmt.Fprintln(w, "No kernel details. Whether notifications were enabled is unknown.")
			} else {
				fmt.Fprintln(w, "Loss signals do not measure how many events were lost.")
			}
		}
		r.writeOutcomes(w)
		fmt.Fprintln(w, "\nBuilt-in                Evidence     Sections (gaps in parentheses)")
		for _, row := range r.Modules {
			if len(row.Sections) == 0 && len(row.Gaps) == 0 {
				fmt.Fprintf(w, "%-23s %s\n", row.Name, row.Status)
				continue
			}
			labels := slices.Clone(row.Sections)
			for _, gap := range row.Gaps {
				labels = append(labels, gap.Label())
			}
			fmt.Fprintf(w, "%-23s %-12s %s\n", row.Name, row.DisplayStatus(), strings.Join(labels, "\n"+strings.Repeat(" ", 37)))
		}
		fmt.Fprintln(w, "\nPresent = all mapped sections readable. Partial = only some readable.")
		fmt.Fprintln(w, "No details = none readable. Only enabled built-ins count toward the total.")
		fmt.Fprintln(w, "No mapping = this reader defines no sections for that module.")
		fmt.Fprintln(w, "Missing = absent from the reply. This does not verify protection.")
	}
	return w.Flush()
}
