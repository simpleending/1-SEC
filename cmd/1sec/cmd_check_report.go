package main

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

//go:embed check_report.html
var checkReportHTML string

// checkReport is the result of any check as a page or a table for a spreadsheet.
type checkReport struct {
	Title, Saved string
	Rows         []checkReportRow
	Passed       []string // names of checks with no finding
	Notes        []string
	Counts       filecheck.Counts
	ByCheck      bool // Counts are checks, and one of them can have several rows
}

type checkReportRow struct {
	Status, Severity, Check, Title, Where, Resource, Detail, Why, Fix string
	Commands                                                          []string
}

// Groups puts what needs work first.
func (r checkReport) Groups() []checkReportGroup {
	groups := []checkReportGroup{{filecheck.Fail, "To change", nil}, {filecheck.Unknown, "Unknown: could not be decided", nil}, {filecheck.Skipped, "Accepted", nil}}
	for i := range groups {
		for _, row := range r.Rows {
			if row.Status == groups[i].Status {
				groups[i].Rows = append(groups[i].Rows, row)
			}
		}
	}
	return slices.DeleteFunc(groups, func(g checkReportGroup) bool { return len(g.Rows) == 0 })
}

type checkReportGroup struct {
	Status, Name string
	Rows         []checkReportRow
}

// writeCheckReport writes CSV or HTML. Names and texts come from files and
// other systems, so each is cleaned.
func writeCheckReport(w io.Writer, format string, r checkReport) error {
	for i := range r.Rows {
		row := &r.Rows[i]
		for _, text := range []*string{&row.Check, &row.Title, &row.Where, &row.Resource, &row.Detail, &row.Why, &row.Fix} {
			*text = oneLine(*text)
		}
		for n := range row.Commands {
			row.Commands[n] = oneLine(row.Commands[n])
		}
	}
	for i := range r.Notes {
		r.Notes[i] = oneLine(r.Notes[i])
	}
	r.Title = oneLine(r.Title)
	if format == "html" {
		r.Saved = incidentTime(time.Now())
		page, err := template.New("check").Funcs(template.FuncMap{"upper": strings.ToUpper}).Parse(reportStyle + checkReportHTML)
		if err != nil {
			return err
		}
		var b bytes.Buffer
		if err := page.Execute(&b, r); err != nil {
			return err
		}
		_, err = w.Write(b.Bytes())
		return err
	}
	out := csv.NewWriter(w)
	_ = out.Write([]string{"status", "severity", "check", "title", "where", "resource", "detail", "why", "fix"})
	line := func(cells ...string) {
		for i := range cells {
			cells[i] = csvCell(cells[i])
		}
		_ = out.Write(cells)
	}
	for _, g := range r.Groups() {
		for _, row := range g.Rows {
			line(row.Status, row.Severity, row.Check, row.Title, row.Where, row.Resource, row.Detail, row.Why, strings.Join(slices.Concat([]string{row.Fix}, row.Commands), "\n"))
		}
	}
	for _, name := range r.Passed {
		line(filecheck.Pass, "", name, "", "", "", "", "", "")
	}
	// A table that hides what was not read would look better than the truth.
	for _, note := range r.Notes {
		line("not read", "", "", "", "", "", note, "", "")
	}
	out.Flush()
	return out.Error()
}

func fileReport(title string, r *filecheck.Report) checkReport {
	out := checkReport{Title: title, Counts: r.Summary}
	for _, f := range r.Findings {
		row := checkReportRow{Status: f.Status, Severity: f.Severity, Check: f.Check, Title: f.Title, Where: f.File, Resource: f.Resource, Detail: f.Detail, Why: f.Why, Fix: f.Fix}
		if f.Line > 0 {
			row.Where += ":" + strconv.Itoa(f.Line)
		}
		if f.Status == filecheck.Skipped {
			row.Detail += ". Accepted: " + f.Reason
		}
		if f.System {
			row.Detail += ". A part of the cluster itself, which often needs this"
		}
		out.Rows = append(out.Rows, row)
	}
	for id, n := range r.Checks {
		if n.Pass > 0 && n.Fail+n.Unknown+n.Skipped == 0 {
			out.Passed = append(out.Passed, id)
		}
	}
	slices.Sort(out.Passed)
	for _, n := range r.Notes {
		where := n.File
		if n.Line > 0 {
			where += ":" + strconv.Itoa(n.Line)
		}
		out.Notes = append(out.Notes, strings.TrimPrefix(where+": "+n.Text, ": "))
	}
	if r.Dropped > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d more are not shown or not checked, because the limit is reached", r.Dropped))
	}
	if len(r.Read) == 0 {
		out.Notes = append(out.Notes, "Nothing was read that these checks know, so nothing can be said")
	}
	if r.NewOnly {
		out.Notes = append(out.Notes, "This report shows only what the saved result does not have")
	}
	return out
}

func hostReport(results []hostcheck.Result, admin bool) checkReport {
	s := hostcheck.Summarize(results)
	out := checkReport{Title: "Security settings of this computer", Counts: filecheck.Counts{Pass: s.Pass, Fail: s.Fail, Unknown: s.Unknown}}
	for _, r := range results {
		if r.Status == hostcheck.Pass {
			out.Passed = append(out.Passed, r.ID+": "+r.Title)
			continue
		}
		out.Rows = append(out.Rows, checkReportRow{Status: r.Status, Check: r.ID, Title: r.Title, Detail: r.Detail, Fix: r.Fix})
	}
	if !admin && s.Unknown > 0 {
		out.Notes = append(out.Notes, "This ran without administrator rights, so some settings could not be read")
	}
	return out
}

// cmdCheckAWS shows the last result of the source aws_posture of the running engine.
func cmdCheckAWS(configPath, format, output string) {
	format = strings.ToLower(strings.TrimSpace(format))
	if !slices.Contains([]string{"table", "json", "csv", "html"}, format) {
		fileCheckError("--format of --aws is table, json, csv or html")
	}
	body, err := apiGet(apiBase(configPath, "", 0)+"/api/v1/status", resolveAPIKey("", configPath), 30*time.Second)
	if err != nil {
		fileCheckError("%v", err)
	}
	accounts, err := readAWSPosture(body)
	if err != nil {
		fileCheckError("%v", err)
	}
	w, done := outputWriter(output)
	code, err := writeAWSPosture(w, format, accounts)
	if err != nil {
		fileCheckError("%v", err)
	}
	done()
	os.Exit(code)
}

func readAWSPosture(status []byte) ([]collect.AWSPostureReport, error) {
	var reply struct {
		Accounts []collect.AWSPostureReport `json:"aws_posture"`
	}
	if err := json.Unmarshal(status, &reply); err != nil {
		return nil, errors.New("the engine gave an answer that is no status")
	}
	if len(reply.Accounts) == 0 {
		return nil, errors.New("the engine has no AWS result yet; it needs a source of the type aws_posture, and the first scan takes some minutes")
	}
	return reply.Accounts, nil
}

// writeAWSPosture returns the exit code: 1 with open findings, 2 when something
// is unknown.
func writeAWSPosture(w io.Writer, format string, accounts []collect.AWSPostureReport) (int, error) {
	r := awsReport(accounts)
	code := 0
	if r.Counts.Fail > 0 {
		code = 1
	} else if r.Counts.Unknown > 0 || len(r.Notes) > 0 {
		code = 2
	}
	switch format {
	case "json":
		data, err := json.MarshalIndent(accounts, "", "  ")
		if err != nil {
			return code, err
		}
		_, err = fmt.Fprintln(w, string(data))
		return code, err
	case "csv", "html":
		return code, writeCheckReport(w, format, r)
	}
	fmt.Fprintf(w, "%s %s\n\n", bold("🔍"), oneLine(r.Title))
	tbl := NewTable(w, "STATUS", "SEVERITY", "CHECK", "WHERE", "RESOURCE", "DETAIL")
	color := map[string]func(string) string{filecheck.Fail: red, filecheck.Unknown: yellow, filecheck.Skipped: dim}
	for _, g := range r.Groups() {
		for _, row := range g.Rows {
			tbl.AddRow(color[row.Status](strings.ToUpper(row.Status)), row.Severity, row.Check, row.Where, row.Resource, row.Detail)
		}
	}
	if len(tbl.rows) > 0 {
		tbl.Render()
		fmt.Fprintln(w)
	}
	for _, note := range r.Notes {
		fmt.Fprintf(w, "  - %s\n", oneLine(note))
	}
	fmt.Fprintf(w, "Checks: %d pass, %d fail, %d unknown. Accepted findings: %d. Unknown is not a pass.\n", r.Counts.Pass, r.Counts.Fail, r.Counts.Unknown, r.Counts.Skipped)
	fmt.Fprintln(w, "The commands that fix each finding are in --format html, csv and json. 1-SEC never runs them.")
	return code, nil
}

func awsReport(accounts []collect.AWSPostureReport) checkReport {
	out := checkReport{ByCheck: true}
	var names []string
	for _, a := range accounts {
		name := cmp.Or(a.Account, "unknown account")
		if a.SignIn != "" {
			name += " (" + a.SignIn + ")"
		}
		read := "read " + incidentTime(a.LastScan)
		if a.LastScan.IsZero() {
			read = "not read"
		}
		names = append(names, name+", "+read)
		titles := map[string]string{}
		for _, c := range a.Checks {
			titles[c.Finding] = c.Title
			switch c.Result {
			case "pass":
				out.Counts.Pass++
				out.Passed = append(out.Passed, a.Account+" "+c.Finding)
			case "fail":
				out.Counts.Fail++
			default:
				out.Counts.Unknown++
				row := checkReportRow{Status: filecheck.Unknown, Check: c.Finding, Title: c.Title, Where: a.Account, Detail: "AWS did not answer everything"}
				if calls := slices.Concat(c.Refused, c.Failed); len(calls) > 0 {
					row.Detail = "these calls were refused or failed: " + strings.Join(calls, ", ")
				}
				out.Rows = append(out.Rows, row)
			}
		}
		add := func(f collect.AWSFindingReport, status string) {
			row := checkReportRow{Status: status, Severity: strings.ToLower(f.Severity), Check: f.Finding, Title: titles[f.Finding], Where: strings.TrimSpace(a.Account + " " + f.Region),
				Resource: f.Resource, Detail: f.Detail, Commands: slices.Clone(f.Fix)}
			if status == filecheck.Skipped {
				row.Detail = strings.TrimPrefix(row.Detail+". Accepted until "+f.Until+": "+f.Reason, ". ")
			} else if f.Confirmed != nil && !*f.Confirmed {
				row.Detail = strings.TrimPrefix(row.Detail+". Could not be read again in the last scan", ". ")
			}
			out.Rows = append(out.Rows, row)
		}
		for _, f := range a.Open {
			add(f, filecheck.Fail)
		}
		for _, f := range a.Accepted {
			add(f, filecheck.Skipped)
		}
		out.Counts.Skipped += a.AcceptedTotal
		if more := a.OpenTotal - len(a.Open) + a.FindingsNotKept; more > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%s: %d more open findings are not listed", a.Account, more))
		}
		if a.State != "" && a.State != "current" {
			out.Notes = append(out.Notes, fmt.Sprintf("%s: the last scan is not complete or not recent (%s)", a.Account, a.State))
		}
	}
	out.Title = "AWS settings of " + strings.Join(names, "; ")
	return out
}
