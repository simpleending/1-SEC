package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/clustercheck"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/githubcheck"
)

// fileCheckOptions are the options of check --files, --cluster and --github.
type fileCheckOptions struct {
	files, format, output, newOnly, failOn string
	strict                                 bool
	cluster                                clustercheck.Options
	github                                 githubcheck.Options
}

// fileCheckError ends the command with 2: nothing can be said about the files.
func fileCheckError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, red("error: ")+format+"\n", args...)
	os.Exit(2)
}

func (o *fileCheckOptions) validate() {
	if !slices.Contains([]string{"table", "json", "sarif", "csv", "html"}, o.format) {
		fileCheckError("--format of --files, --cluster and --github is table, json, sarif, csv or html")
	}
	if !slices.Contains(filecheck.Severities, o.failOn) {
		fileCheckError("--fail-on is high, medium or low")
	}
}

// cmdCheckFiles finds dangerous settings in deployment files. It changes nothing.
func cmdCheckFiles(o fileCheckOptions) {
	o.validate()
	var report *filecheck.Report
	var err error
	if o.files == "-" {
		report, err = filecheck.Stream(os.Stdin, "-")
	} else {
		report, err = filecheck.Files(context.Background(), o.files)
	}
	if err != nil {
		fileCheckError("reading %s: %v", o.files, err)
	}
	finishFileCheck(o, report, "Settings in deployment files (nothing is changed)")
}

// cmdCheckCluster does the same checks on a running Kubernetes cluster, read only.
func cmdCheckCluster(o fileCheckOptions) {
	o.validate()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, name, err := clustercheck.Run(ctx, o.cluster)
	if err != nil {
		if name != "" {
			name = " " + name
		}
		fileCheckError("reading the cluster%s: %v", oneLine(name), err)
	}
	finishFileCheck(o, report, fmt.Sprintf("Settings in the cluster %s (read only)", oneLine(name)))
}

// cmdCheckGitHub checks the settings of a GitHub repository, read only.
func cmdCheckGitHub(o fileCheckOptions) {
	o.validate()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	o.github.Token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if o.github.Token == "" {
		fmt.Fprintln(os.Stderr, "GITHUB_TOKEN is not set, so GitHub shows only what is public. The rest will be unknown.")
	}
	report, err := githubcheck.Run(ctx, o.github)
	if err != nil {
		fileCheckError("%v", err)
	}
	finishFileCheck(o, report, "Settings of the GitHub repository "+report.GitHub+" (read only)")
}

// finishFileCheck compares, writes and ends the command.
func finishFileCheck(o fileCheckOptions, report *filecheck.Report, title string) {
	report.Made = time.Now().UTC().Truncate(time.Second)
	if o.newOnly != "" {
		f, err := os.Open(o.newOnly)
		if err != nil {
			fileCheckError("opening the saved result: %v", err)
		}
		err = report.KeepNew(f)
		_ = f.Close()
		if err != nil {
			fileCheckError("%s: %v", o.newOnly, err)
		}
	}
	w, done := outputWriter(o.output)
	switch o.format {
	case "json":
		data, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintln(w, string(data))
	case "sarif":
		writeFileSARIF(w, report)
	case "csv", "html":
		if err := writeCheckReport(w, o.format, fileReport(strings.TrimSuffix(title, " (nothing is changed)"), report)); err != nil {
			fileCheckError("%v", err)
		}
	default:
		writeFileCheck(w, title, report)
	}
	done()
	os.Exit(fileCheckExit(report, o.failOn, o.strict))
}

// fileCheckExit is 0 when nothing failed, 1 when a check failed, and 2 when the
// result does not cover what it should.
func fileCheckExit(r *filecheck.Report, failOn string, strict bool) int {
	switch {
	case r.Failed(failOn) > 0:
		return 1
	case r.Incomplete(), len(r.Read) == 0, strict && (r.Summary.Unknown > 0 || len(r.Notes) > 0):
		return 2
	}
	return 0
}

func writeFileCheck(w io.Writer, title string, r *filecheck.Report) {
	fmt.Fprintf(w, "%s %s\n\n", bold("🔍"), title)
	row := map[string]string{filecheck.Fail: red("FAIL"), filecheck.Unknown: yellow("UNKNOWN"), filecheck.Skipped: dim("SKIPPED")}
	noFiles := r.Cluster || r.GitHub != ""
	show := func(system bool) {
		tbl := NewTable(w, "STATUS", "SEVERITY", "CHECK", "WHERE", "RESOURCE", "DETAIL")
		if noFiles {
			tbl = NewTable(w, "STATUS", "SEVERITY", "CHECK", "RESOURCE", "DETAIL")
		}
		for _, f := range r.Findings {
			if f.System != system {
				continue
			}
			where, detail := f.File, f.Detail
			if f.Line > 0 {
				where = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			if f.Status == filecheck.Skipped {
				detail += ". Accepted: " + f.Reason
			}
			if noFiles {
				tbl.AddRow(row[f.Status], f.Severity, f.Check, f.Resource, detail)
			} else {
				tbl.AddRow(row[f.Status], f.Severity, f.Check, where, f.Resource, detail)
			}
		}
		if len(tbl.rows) > 0 {
			tbl.Render()
			fmt.Fprintln(w)
		}
	}
	show(false)
	if slices.ContainsFunc(r.Findings, func(f filecheck.Finding) bool { return f.System }) {
		fmt.Fprintln(w, bold("Parts of the cluster itself (they often need these rights; look for names that you do not know)"))
		show(true)
	}

	told := map[string]bool{}
	for _, f := range r.Findings {
		if f.Status != filecheck.Fail || f.System || told[f.Check] {
			continue
		}
		if len(told) == 0 {
			fmt.Fprintln(w, bold("Why it matters and what to change"))
		}
		told[f.Check] = true
		fmt.Fprintf(w, "  %s: %s\n    %s\n    %s\n", f.Check, f.Title, f.Why, f.Fix)
	}
	if len(told) > 0 {
		fmt.Fprintln(w)
	}

	if len(r.Notes) > 0 {
		fmt.Fprintln(w, bold("Not read or not checked"))
		for _, n := range r.Notes {
			where := n.File
			if n.Line > 0 {
				where = fmt.Sprintf("%s:%d", n.File, n.Line)
			}
			if where != "" {
				where += ": "
			}
			// The dash keeps a name such as ::error:: from starting the line, which
			// GitHub Actions would take for an order.
			fmt.Fprintf(w, "  - %s\n", oneLine(where+n.Text))
		}
		fmt.Fprintln(w)
	}
	var read []string
	for kind, n := range r.Read {
		read = append(read, fmt.Sprintf("%s %d", kind, n))
	}
	slices.Sort(read)
	if len(read) == 0 {
		fmt.Fprintln(w, "Nothing was read that these checks know, so nothing can be said.")
	} else if noFiles {
		fmt.Fprintf(w, "Read: %s.\n", strings.Join(read, ", "))
	} else {
		fmt.Fprintf(w, "Read: %s. Other files: %d.\n", strings.Join(read, ", "), r.Other)
	}
	if r.Dropped > 0 {
		fmt.Fprintf(w, "%d more are not shown or not checked, because the limit is reached.\n", r.Dropped)
	}
	if r.NewOnly {
		fmt.Fprint(w, "Only what the saved result does not have: ")
	}
	s := r.Summary
	fmt.Fprintf(w, "%d pass, %d fail, %d unknown, %d skipped. Unknown is not a pass.\n", s.Pass, s.Fail, s.Unknown, s.Skipped)
	if r.Cluster {
		fmt.Fprintf(w, "Parts of the cluster itself: %d pass, %d fail, %d unknown.\n", r.System.Pass, r.System.Fail, r.System.Unknown)
	}
	fmt.Fprintln(w, "These checks cover common settings only. A pass does not mean that everything is secure.")
}

// writeFileSARIF writes SARIF 2.1.0 with rules, places and accepted findings.
func writeFileSARIF(w io.Writer, r *filecheck.Report) {
	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{Name: "1sec", Version: version}}, Results: []sarifResult{}}
	rules := filecheck.Rules()
	if r.GitHub != "" {
		rules = githubcheck.Rules()
	}
	for _, c := range rules {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{ID: c.ID, Short: sarifMessage{c.Title}, Full: &sarifMessage{c.Why}, Help: &sarifMessage{c.Fix}})
	}
	for _, f := range r.Findings {
		out := sarifResult{RuleID: f.Check, Level: sarifLevel(f.Severity), Message: sarifMessage{f.Resource + ": " + f.Detail + ". " + f.Fix}}
		place := sarifLocation{Logical: []sarifLogical{{Name: f.Resource}}}
		if f.File != "" && f.File != "-" {
			place.Physical = &sarifPhysical{Artifact: sarifArtifact{URI: (&url.URL{Path: f.File}).EscapedPath()}, Region: sarifRegion{StartLine: max(f.Line, 1)}}
		}
		out.Locations = []sarifLocation{place}
		switch f.Status {
		case filecheck.Unknown: // SARIF has its own word for "cannot be decided"
			out.Kind, out.Level = "open", "none"
		case filecheck.Skipped:
			out.Suppressions = []sarifSuppression{{Kind: "inSource", Justification: f.Reason}}
		}
		run.Results = append(run.Results, out)
	}
	call := sarifInvocation{Successful: !r.Incomplete() && len(r.Read) > 0}
	for _, n := range r.Notes {
		level := "note"
		if n.Incomplete {
			level = "error"
		}
		call.Notes = append(call.Notes, sarifNotification{Level: level, Message: sarifMessage{strings.TrimPrefix(n.File+": "+n.Text, ": ")}})
	}
	run.Invocations = []sarifInvocation{call}
	data, _ := json.MarshalIndent(sarifReport{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{run}}, "", "  ")
	fmt.Fprintln(w, string(data))
}
