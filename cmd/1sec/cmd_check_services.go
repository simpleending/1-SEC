package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/hostcheck"
	"github.com/1sec-project/1sec/internal/servicecheck"
)

// cmdCheckServices reads the settings of database and web servers. It changes
// nothing.
func cmdCheckServices(args []string) {
	fs := flag.NewFlagSet("check services", flag.ExitOnError)
	root := fs.String("root", "/", "Read the files of this unpacked image or mounted disk")
	format := fs.String("format", "table", "Output format: table, json, csv, html")
	jsonOut := fs.Bool("json", false, "Same as --format json")
	if rest := parseMixedFlags(fs, args); len(rest) > 0 {
		errorf("usage: 1sec check services [--root <folder>]")
	}
	kind := strings.ToLower(strings.TrimSpace(*format))
	if *jsonOut {
		kind = "json"
	}
	if !slices.Contains([]string{"table", "json", "csv", "html"}, kind) {
		errorf("--format of check services is table, json, csv or html")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	results, notes, err := servicecheck.Run(ctx, *root)
	if err != nil {
		errorf("%s", oneLine(err.Error()))
	}
	if err := writeServices(os.Stdout, kind, *root, results, notes); err != nil {
		errorf("%v", err)
	}
	if serviceCounts(results).Fail > 0 {
		stop()
		os.Exit(1)
	}
}

func serviceCounts(results []servicecheck.Result) hostcheck.Summary {
	plain := make([]hostcheck.Result, len(results))
	for i, r := range results {
		plain[i] = r.Result
	}
	return hostcheck.Summarize(plain)
}

func writeServices(w io.Writer, format, root string, results []servicecheck.Result, notes []string) error {
	s := serviceCounts(results)
	title := "Settings of database and web servers"
	if root != "/" {
		title += " in " + oneLine(root)
	}
	if len(results) == 0 {
		notes = append([]string{"no settings of " + strings.Join(servicecheck.Names(), ", ") + " were found in the usual places"}, notes...)
	}
	switch format {
	case "json":
		data, err := json.MarshalIndent(map[string]any{
			"checks": append([]servicecheck.Result{}, results...), "total": len(results), "summary": s, "notes": append([]string{}, notes...),
		}, "", "  ")
		if err == nil {
			_, err = fmt.Fprintln(w, string(data))
		}
		return err
	case "csv", "html":
		out := checkReport{Title: title, Notes: notes, ByCheck: true, Counts: filecheck.Counts{Pass: s.Pass, Fail: s.Fail, Unknown: s.Unknown}}
		for _, r := range results {
			if r.Status == hostcheck.Pass {
				out.Passed = append(out.Passed, r.File+": "+r.Title)
				continue
			}
			out.Rows = append(out.Rows, checkReportRow{Status: r.Status, Check: r.ID, Title: r.Title, Where: r.File, Resource: r.Service, Detail: r.Detail, Fix: r.Fix})
		}
		return writeCheckReport(w, format, out)
	}
	fmt.Fprintf(w, "%s %s (nothing is changed)\n", bold("🔍"), title)
	for start := 0; start < len(results); {
		end := start + 1
		for end < len(results) && results[end].File == results[start].File {
			end++
		}
		fmt.Fprintf(w, "\n%s %s\n", bold(results[start].Service), oneLine(results[start].File))
		tbl := NewTable(w, "CHECK", "STATUS", "DETAIL")
		for _, r := range results[start:end] {
			status := yellow("UNKNOWN")
			switch r.Status {
			case hostcheck.Pass:
				status = green("PASS")
			case hostcheck.Fail:
				status = red("FAIL")
			}
			tbl.AddRow(r.ID, status, oneLine(r.Detail))
		}
		tbl.Render()
		for _, r := range results[start:end] {
			if r.Status == hostcheck.Fail {
				fmt.Fprintf(w, "  To change %s: %s\n", r.ID, r.Fix)
			}
		}
		start = end
	}
	for _, note := range notes {
		fmt.Fprintf(w, "\nNote: %s\n", oneLine(note))
	}
	fmt.Fprintf(w, "\n%d pass, %d fail, %d unknown. Unknown is not a pass.\n", s.Pass, s.Fail, s.Unknown)
	fmt.Fprintln(w, "Only the settings files are read. A server can also take settings from its start command.")
	return nil
}
