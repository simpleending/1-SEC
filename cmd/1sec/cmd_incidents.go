package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const incidentsPath = "/api/v1/incidents"

//go:embed incident.html
var incidentHTML string

func cmdIncidents(args []string) {
	if len(args) > 0 {
		switch args[0] {
		case "show":
			showIncident(args[1:])
			return
		case "explain":
			explainOne("incident", incidentsPath+"/", args[1:])
			return
		case "close", "reopen", "assign":
			changeIncident(args[0], args[1:])
			return
		}
	}
	fs := flag.NewFlagSet("incidents", flag.ExitOnError)
	o := addAPIOptions(fs)
	state := fs.String("state", "", "Only open or closed ones")
	limit := fs.Int("limit", 50, "At most this many, 1 to 200")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	parseFlags(fs, args)
	if fs.NArg() != 0 {
		errorf("use 1sec incidents, or 1sec incidents show, explain, close, reopen or assign with an ID")
	}
	base, key := o.connect()
	q := url.Values{"limit": {fmt.Sprint(*limit)}}
	if *state != "" {
		q.Set("state", *state)
	}
	body, err := apiGet(base+incidentsPath+"?"+q.Encode(), key, *o.timeout)
	if err != nil {
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if err := renderIncidents(os.Stdout, body); err != nil {
		errorf("%v", err)
	}
}

func renderIncidents(w io.Writer, body []byte) error {
	var reply struct {
		Incidents []struct {
			core.Incident
			Alerts int `json:"alert_count"`
		} `json:"incidents"`
		Total  int                  `json:"total"`
		Status *core.IncidentStatus `json:"status"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || reply.Status == nil {
		return errors.New("the engine did not return a list of incidents")
	}
	if reply.Status.Problem != "" {
		fmt.Fprintln(w, yellow(core.PlainText(reply.Status.Problem, 400)))
	}
	if len(reply.Incidents) == 0 {
		fmt.Fprintln(w, "No incident. One opens when alerts of several modules form an attack chain.")
	}
	for _, i := range reply.Incidents {
		fmt.Fprintf(w, "%s  %-8s  %-8s  %s\n    %d alerts, the last one %s\n", i.ID, i.State, i.Severity, core.PlainText(i.Title, 200), i.Alerts, localTime(i.LastAlert))
		if about := incidentAbout(i.Subjects); about != "" {
			fmt.Fprintf(w, "    about %s\n", about)
		}
		if i.Owner != "" {
			fmt.Fprintf(w, "    %s works on it\n", core.PlainText(i.Owner, 128))
		}
	}
	if more := reply.Total - len(reply.Incidents); more > 0 {
		fmt.Fprintf(w, "%d more are not shown. Use --limit or --state.\n", more)
	}
	if n := reply.Status.Removed; n > 0 {
		fmt.Fprintf(w, "%d older incidents were removed to make room.\n", n)
	}
	if n := reply.Status.ChainsNotOpened; n > 0 {
		fmt.Fprintf(w, "%d attack chains opened no incident since the start: an exception keeps their alerts quiet, or only a proxy or shared address links them.\n", n)
	}
	return nil
}

func localTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

func incidentAbout(subjects []core.IncidentSubject) string {
	var out []string
	for _, s := range subjects {
		if len(out) == 4 {
			out = append(out, fmt.Sprintf("%d more", len(subjects)-4))
			break
		}
		out = append(out, s.Kind+" "+core.PlainText(s.Label(), 120))
	}
	return strings.Join(out, ", ")
}

func showIncident(args []string) {
	fs := flag.NewFlagSet("incidents-show", flag.ExitOnError)
	o := addAPIOptions(fs)
	format := fs.String("format", "table", "table, json, markdown or html")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	out := fs.String("output", "", "Write to a new file")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("one incident ID is required: 1sec incidents show inc-0123456789ab")
	}
	if *asJSON {
		*format = "json"
	}
	if *format != "table" && *format != "json" && *format != "markdown" && *format != "html" {
		errorf("--format must be table, json, markdown or html")
	}
	base, key := o.connect()
	body, err := apiGet(base+incidentsPath+"/"+url.PathEscape(fs.Arg(0)), key, *o.timeout)
	if err != nil {
		errorf("%v", err)
	}
	report, err := renderIncident(body, *format)
	if err != nil {
		errorf("%v", err)
	}
	if err := deliverAlertReport(*out, true, func(w io.Writer) { _, _ = w.Write(report) }); err != nil {
		errorf("%v", err)
	}
}

func changeIncident(action string, args []string) {
	fs := flag.NewFlagSet("incidents-"+action, flag.ExitOnError)
	o := addAPIOptions(fs)
	note := fs.String("note", "", "What you found, at most 300 characters")
	var to *string
	if action == "assign" {
		fs.Func("to", "Who works on it, or an empty text for nobody", func(name string) error { to = &name; return nil })
	}
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("one incident ID is required: 1sec incidents %s inc-0123456789ab", action)
	}
	request := map[string]string{"note": *note}
	if action == "assign" {
		if to == nil {
			errorf("say who works on it: 1sec incidents assign %s --to anna", fs.Arg(0))
		}
		request["owner"] = *to
	}
	payload, _ := json.Marshal(request)
	base, key := o.connect()
	body, err := apiPost(base+incidentsPath+"/"+url.PathEscape(fs.Arg(0))+"/"+action, payload, key, *o.timeout)
	var reply struct {
		Warning string `json:"warning"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(body, &reply)
	if err != nil {
		if reply.Error != "" && !errors.Is(err, errNotAuthorized) {
			err = errors.New(reply.Error)
		}
		errorf("%v", err)
	}
	switch {
	case action == "assign" && strings.TrimSpace(*to) == "":
		fmt.Printf("%s Nobody works on %s now.\n", green("✓"), fs.Arg(0))
	case action == "assign":
		fmt.Printf("%s %s works on %s. Nobody was told.\n", green("✓"), core.PlainText(*to, 128), fs.Arg(0))
	case action == "close":
		fmt.Printf("%s %s is closed. Its alerts are unchanged. A new attack chain about the same subject opens it again.\n", green("✓"), fs.Arg(0))
	default:
		fmt.Printf("%s %s is open again.\n", green("✓"), fs.Arg(0))
	}
	if reply.Warning != "" {
		warnf("%s", reply.Warning)
	}
}

// incidentReport is one incident for a person to read.
type incidentReport struct {
	core.Incident
	Notice    string
	Questions []string
	Saved     string
}

func renderIncident(body []byte, format string) ([]byte, error) {
	r := incidentReport{Notice: "The logs reported these names, addresses and texts. 1-SEC did not verify them, and alerts that belong together do not prove a common cause."}
	if err := json.Unmarshal(body, &r.Incident); err != nil || !strings.HasPrefix(r.ID, "inc-") {
		return nil, errors.New("the engine did not return an incident")
	}
	if format == "json" {
		return append(body, '\n'), nil
	}
	r.Questions, r.Saved = incidentQuestions(r.Incident), incidentTime(time.Now())
	var b bytes.Buffer
	switch format {
	case "html":
		page, err := template.New("incident").Funcs(template.FuncMap{"at": incidentTime, "repeats": func(a core.IncidentAlert) string { return repeatText(a, incidentTime) }}).Parse(reportStyle + incidentHTML)
		if err != nil {
			return nil, err
		}
		err = page.Execute(&b, r)
		return b.Bytes(), err
	case "markdown":
		r.markdown(&b)
	default:
		r.table(&b)
	}
	return b.Bytes(), nil
}

func incidentTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// incidentQuestions lists what the alerts leave open.
func incidentQuestions(i core.Incident) []string {
	out := []string{"Did the attack succeed? Alerts show attempts and signs, not the result."}
	kinds := map[string]bool{}
	for _, s := range i.Subjects {
		kinds[s.Kind] = true
	}
	if !kinds["person"] {
		out = append(out, "Which account was used? No alert names one.")
	}
	if !kinds["host"] {
		out = append(out, "On which computer did it happen? No alert names one.")
	}
	for _, s := range i.Subjects {
		if s.Kind == "address" && !s.Joins {
			out = append(out, fmt.Sprintf("Who used %s at that time? It is %s.", s.Label(), strings.TrimPrefix(s.Why, "only ")))
		}
	}
	open, gone := 0, 0
	for _, a := range i.Alerts {
		switch a.Status {
		case "":
			gone++
		case "OPEN":
			open++
		}
	}
	if open > 0 {
		out = append(out, fmt.Sprintf("%d of %d rows are still open: nobody has judged these alerts.", open, len(i.Alerts)))
	}
	if gone > 0 {
		out = append(out, fmt.Sprintf("%d alerts are no longer in the alert list, so only this short copy is left.", gone))
	}
	if i.More > 0 {
		out = append(out, fmt.Sprintf("%d more alerts fit, but an incident has at most %d rows.", i.More, len(i.Alerts)))
	}
	if i.OtherPeople > 0 {
		out = append(out, fmt.Sprintf("%d alerts came from an address of this incident but name other people. They are not listed. Is it one attacker, or an address that many people use?", i.OtherPeople))
	}
	if i.AfterClose > 0 {
		out = append(out, fmt.Sprintf("%d alerts about the same subjects came while it was closed. They are not listed.", i.AfterClose))
	}
	return out
}

func (r incidentReport) table(w io.Writer) {
	line := func(name, value string) {
		if value != "" {
			fmt.Fprintf(w, "  %-10s %s\n", name, value)
		}
	}
	fmt.Fprintf(w, "%s  %s\n", bold(r.ID), core.PlainText(r.Title, 200))
	line("State", r.State)
	line("Owner", core.PlainText(r.Owner, 128))
	line("Severity", r.Severity)
	line("Opened", localTime(r.OpenedAt))
	line("Last alert", localTime(r.LastAlert))
	line("Chains", core.PlainText(strings.Join(r.Chains, ", "), 1000))
	line("Steps", core.PlainText(strings.Join(r.Steps, ", "), 1000))
	fmt.Fprintln(w, "\nAbout")
	for _, s := range r.Subjects {
		fmt.Fprintf(w, "  %-8s %s\n", s.Kind, core.PlainText(s.Label(), 300))
		if s.Why != "" {
			fmt.Fprintf(w, "           later alerts about it do not join: %s\n", s.Why)
		}
	}
	fmt.Fprintln(w, "\nAlerts, oldest first")
	for _, a := range r.Alerts {
		fmt.Fprintf(w, "  %s  %-8s  %-14s  %s\n      %s\n      joined by: %s", localTime(a.Timestamp), a.Severity, strings.ToLower(orText(a.Status, "gone")), a.Module, core.PlainText(a.Title, 200)+repeatText(a, localTime), a.Link)
		for _, about := range []string{a.Person, a.Host, a.Address} {
			if about != "" {
				fmt.Fprint(w, "  "+core.PlainText(about, 200))
			}
		}
		fmt.Fprintf(w, "\n      %s\n", a.ID)
	}
	fmt.Fprintln(w, "\nHistory")
	for _, c := range r.Changes {
		fmt.Fprintf(w, "  %s  %s by %s  %s\n", localTime(c.At), core.PlainText(c.What(), 200), core.PlainText(c.By, 128), core.PlainText(c.Note, 300))
	}
	fmt.Fprintln(w, "\nOpen questions")
	for _, q := range r.Questions {
		fmt.Fprintln(w, "  - "+core.PlainText(q, 600))
	}
	fmt.Fprintln(w, "\n"+r.Notice)
}

func repeatText(a core.IncidentAlert, at func(time.Time) string) string {
	if a.Repeats == 0 || a.Last == nil {
		return ""
	}
	return fmt.Sprintf(", and %d more like it until %s", a.Repeats, at(*a.Last))
}

func orText(text, other string) string {
	if text == "" {
		return other
	}
	return text
}

func (r incidentReport) markdown(w io.Writer) {
	fmt.Fprintf(w, "# Incident %s: %s\n\n", r.ID, plainMarkdown(r.Title))
	fmt.Fprintf(w, "%s\n\n", r.Notice)
	fmt.Fprintf(w, "| | |\n|---|---|\n| State | %s |\n| Owner | %s |\n| Severity | %s |\n| Opened | %s |\n| Last alert | %s |\n| Attack chains | %s |\n| Steps (MITRE ATT&CK) | %s |\n| Saved | %s |\n",
		plainMarkdown(r.State), plainMarkdown(orText(r.Owner, "nobody")), plainMarkdown(r.Severity), incidentTime(r.OpenedAt), incidentTime(r.LastAlert), plainMarkdown(strings.Join(r.Chains, ", ")), plainMarkdown(strings.Join(r.Steps, ", ")), r.Saved)
	fmt.Fprint(w, "\n## About\n\n| What | Name | Later alerts join |\n|---|---|---|\n")
	for _, s := range r.Subjects {
		fmt.Fprintf(w, "| %s | %s | %s |\n", plainMarkdown(s.Kind), plainMarkdown(s.Label()), plainMarkdown(joinText(s)))
	}
	fmt.Fprint(w, "\n## Alerts, oldest first\n\n| Time | Severity | State | Module | Alert | Person | Computer | Address | Joined by |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, a := range r.Alerts {
		cells := []string{incidentTime(a.Timestamp), a.Severity, orText(a.Status, "gone"), a.Module, a.Title + repeatText(a, incidentTime), a.Person, a.Host, a.Address, a.Link}
		for n := range cells {
			cells[n] = plainMarkdown(cells[n])
		}
		fmt.Fprintf(w, "| %s |\n", strings.Join(cells, " | "))
	}
	fmt.Fprint(w, "\n## History\n\n")
	for _, c := range r.Changes {
		fmt.Fprintf(w, "- %s: %s by %s", incidentTime(c.At), plainMarkdown(c.What()), plainMarkdown(c.By))
		if c.Note != "" {
			fmt.Fprintf(w, ". Note: %s", plainMarkdown(c.Note))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "\n## Open questions\n\n")
	for _, q := range r.Questions {
		fmt.Fprintf(w, "- %s\n", plainMarkdown(q))
	}
}

func joinText(s core.IncidentSubject) string {
	if s.Joins {
		return "yes"
	}
	return "no: " + s.Why
}

// plainMarkdown keeps text from becoming a link, an image, a table cell or HTML:
// an attacker can choose a user name.
func plainMarkdown(text string) string {
	var b strings.Builder
	for _, r := range core.PlainText(text, 2000) {
		switch {
		case r == '<' || r == '>' || r == '&':
			fmt.Fprintf(&b, "&#%d;", r)
		case strings.ContainsRune("\\`*_{}[]()#!|~@", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	// Many readers turn a bare address into a link.
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), "://", ":&#47;&#47;"), "www.", "www&#46;")
}

func incidentStatusLine(status map[string]any) string {
	data, _ := json.Marshal(status["incidents"])
	var s core.IncidentStatus
	if json.Unmarshal(data, &s) != nil || !s.Enabled {
		return ""
	}
	line := "none"
	if s.Open+s.Closed > 0 {
		line = fmt.Sprintf("%d open, %d closed; see 1sec incidents", s.Open, s.Closed)
	}
	if s.Problem != "" {
		line += "; " + yellow(core.PlainText(s.Problem, 300))
	}
	return line
}
