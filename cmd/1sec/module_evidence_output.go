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
	asJSON := fs.Bool("json", false, "output JSON")
	output := fs.String("output", "", "new report file")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errors.New("usage: 1sec modules evidence [--format table|json|html] [--json] [--output new-file] < modules.json")
	}
	mode := strings.ToLower(strings.TrimSpace(*format))
	if mode != "table" && mode != "json" && mode != "html" {
		return errors.New("module evidence format must be table, json or html")
	}
	if *asJSON {
		mode = "json"
	}
	r, err := readModuleEvidence(src)
	if err != nil {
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
	if m.Value == nil || *m.Value == 0 {
		return false
	}
	switch m.Key {
	case "unreadable", "dropped_starts", "command_line_unknown", "failed_polls", "loss_signals":
		return true
	}
	return false
}

func (r moduleEvidenceReport) write(dst io.Writer, mode string) error {
	if mode == "json" {
		return json.NewEncoder(dst).Encode(r)
	}
	w := bufio.NewWriterSize(dst, 16<<10)
	if mode == "html" {
		page, err := template.New("evidence").Funcs(template.FuncMap{
			"names": func(keys []string) string { return strings.ReplaceAll(strings.Join(keys, ", "), "_", " ") },
		}).Parse(reportStyle + moduleEvidenceHTML)
		if err != nil {
			return err
		}
		if err := page.Execute(w, r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(w, "1-SEC  /  Saved module evidence\n%d/%d built-ins listed, %d with details, %d disabled, %d outside catalog\n", r.Received, len(r.Modules), r.WithDetails, r.Disabled, r.Outside)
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
		fmt.Fprintln(w, "\nBuilt-in                Evidence     Saved sections")
		for _, row := range r.Modules {
			if len(row.Sections) == 0 {
				fmt.Fprintf(w, "%-23s %s\n", row.Name, row.Status)
				continue
			}
			fmt.Fprintf(w, "%-23s %-12s %s\n", row.Name, row.Status, strings.Join(row.Sections, ",\n"+strings.Repeat(" ", 37)))
		}
		fmt.Fprintln(w, "\nPresent = recognized sections. No details = none readable.")
		fmt.Fprintln(w, "No mapping = this reader defines no sections for that module.")
		fmt.Fprintln(w, "Missing = absent from the reply. This does not verify protection.")
	}
	return w.Flush()
}
