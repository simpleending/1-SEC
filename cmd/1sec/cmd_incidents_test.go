package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// An attacker can choose each of these texts.
const (
	badUser  = `<img src=x onerror=alert(1)>|[click](https://evil.example)`
	badTitle = "sign-in of ![x](https://evil.example/p.png) <script>alert(1)</script>"
)

// withIncident lets a real chain open an incident in the engine.
func withIncident(t *testing.T, e *core.Engine, more int) core.Incident {
	t.Helper()
	e.Config.Bus.DataDir = t.TempDir()
	e.Incidents = core.OpenIncidents(e.Config, e.Pipeline)
	e.Pipeline.AddHandler(e.Incidents.Take)
	correlator := core.NewThreatCorrelator(zerolog.Nop(), e.Pipeline, nil)
	send := func(module, title string) {
		event := core.NewSecurityEvent(module, "found", core.SeverityHigh, title)
		event.SourceIP = "203.0.113.7"
		event.Details["username"], event.Details["host_id"] = badUser, "web1"
		a := core.NewAlert(event, title, "")
		e.Pipeline.Process(a)
		correlator.Ingest(a)
	}
	send("auth_fortress", badTitle)
	send("network_guardian", "moved on")
	for n := range more {
		send("network_guardian", fmt.Sprintf("more %d %s", n, strings.Repeat("x", 150)))
	}
	list := e.Incidents.List("")
	if len(list) != 1 {
		t.Fatal(len(list), "incidents")
	}
	return list[0]
}

func TestIncidentReports(t *testing.T) {
	e, address, _ := mcpEngine(t)
	id := withIncident(t, e, 0).ID
	body, err := apiGet(address+incidentsPath+"/"+id, "read-key", 5e9)
	if err != nil {
		t.Fatal(err)
	}
	reports := map[string]string{}
	for _, format := range []string{"table", "json", "markdown", "html"} {
		out, err := renderIncident(body, format)
		if err != nil {
			t.Fatal(format, err)
		}
		reports[format] = string(out)
		for _, want := range []string{id, "203.0.113.7", "web1", "Lateral Movement", "part of a chain", "T1110 Brute Force"} {
			if !strings.Contains(strings.ReplaceAll(reports[format], `\_`, "_"), want) {
				t.Errorf("%s misses %q", format, want)
			}
		}
		if format != "json" && !strings.Contains(reports[format], "Did the attack succeed?") {
			t.Error(format, "has no open questions")
		}
	}
	for _, bad := range []string{"<script>", "<img", "onerror=alert(1)>"} {
		if strings.Contains(reports["html"], bad) || strings.Contains(reports["markdown"], bad) {
			t.Errorf("a report holds %q from an alert", bad)
		}
	}
	for _, bad := range []string{"](http", "![", "https://evil"} {
		if strings.Contains(reports["markdown"], bad) {
			t.Errorf("markdown holds a live %q", bad)
		}
	}
	// No text makes a new cell.
	for _, line := range strings.Split(reports["markdown"], "\n") {
		if strings.Contains(line, "auth\\_fortress") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") != 10 {
			t.Error("broken row:", line)
		}
	}
	var kept core.Incident
	if json.Unmarshal([]byte(reports["json"]), &kept) != nil || len(kept.Alerts) != 3 {
		t.Error("the JSON report is not the incident")
	}
	for _, bad := range []string{"", "{}", `{"id":"alert-1"}`, "[]"} {
		if _, err := renderIncident([]byte(bad), "table"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestIncidentQuestions(t *testing.T) {
	i := core.Incident{More: 7, OtherPeople: 2, AfterClose: 3,
		Subjects: []core.IncidentSubject{{Kind: "address", Value: "10.0.0.5", Why: "a private address, which several computers can share"}},
		Alerts:   []core.IncidentAlert{{Status: "OPEN"}, {Status: "RESOLVED"}, {}}}
	got := strings.Join(incidentQuestions(i), "\n")
	for _, want := range []string{"Which account", "On which computer", "Who used 10.0.0.5", "1 of 3 rows are still open", "1 alerts are no longer", "7 more alerts", "2 alerts came from", "3 alerts about the same"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if got := incidentQuestions(core.Incident{Subjects: []core.IncidentSubject{{Kind: "person", Value: "u-1", Joins: true}, {Kind: "host", Value: "a", Joins: true}}}); len(got) != 1 {
		t.Error(got)
	}
}

func TestIncidentList(t *testing.T) {
	e, address, _ := mcpEngine(t)
	id := withIncident(t, e, 2).ID
	body, err := apiGet(address+incidentsPath+"?limit=50", "read-key", 5e9)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := renderIncidents(&b, body); err != nil || !strings.Contains(b.String(), id) || !strings.Contains(b.String(), "5 alerts") || !strings.Contains(b.String(), "on web1") {
		t.Error(b.String(), err)
	}
	b.Reset()
	if err := renderIncidents(&b, []byte(`{"incidents":[],"total":0,"status":{"enabled":true,"removed_for_room":3,"chains_not_opened":2,"problem":"torn"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"No incident", "3 older", "2 attack chains", "torn"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in %s", want, b.String())
		}
	}
	if renderIncidents(&b, []byte(`{}`)) == nil {
		t.Error("an old engine looks like no incident")
	}
	for want, status := range map[string]string{
		"": `{}`, "none": `{"incidents":{"enabled":true}}`, "1 open, 2 closed": `{"incidents":{"enabled":true,"open":1,"closed":2}}`, "torn": `{"incidents":{"enabled":true,"problem":"torn"}}`,
	} {
		var s map[string]any
		_ = json.Unmarshal([]byte(status), &s)
		if got := incidentStatusLine(s); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%s: %q", status, got)
		}
	}
}

// The commands do what they say on a real API.
func TestIncidentCommands(t *testing.T) {
	e, address, _ := mcpEngine(t)
	id := withIncident(t, e, 0).ID
	port := fmt.Sprint(e.Config.Server.Port)
	if address == "" {
		t.Fatal()
	}
	rest := []string{"--host", "127.0.0.1", "--port", port, "--api-key", "full-key", "--config", filepath.Join(t.TempDir(), "none.yaml")}
	cmdIncidents(append([]string{"close", id, "--note", "our own test"}, rest...))
	if got, _ := e.Incidents.Get(id); got.State != core.IncidentClosed || got.Changes[1].Note != "our own test" {
		t.Errorf("%+v", got.Changes)
	}
	cmdIncidents(append([]string{"reopen", id}, rest...))
	if got, _ := e.Incidents.Get(id); got.State != core.IncidentReopened {
		t.Error(got.State)
	}
	cmdIncidents(append([]string{"assign", id, "--to", "anna"}, rest...))
	path := filepath.Join(t.TempDir(), "incident.html")
	cmdIncidents(append([]string{"show", id, "--format", "html", "--output", path}, rest...))
	if page, err := os.ReadFile(path); err != nil || !bytes.Contains(page, []byte("our own test")) || !bytes.Contains(page, []byte("anna works on it")) || !bytes.Contains(page, []byte("assigned to anna")) || !bytes.HasSuffix(page, []byte("</html>\n")) {
		t.Error("the report is not complete", err)
	}
	cmdIncidents(rest)
}

// beforeOwnerCompletions removes what 1sec incidents assign and explain added later.
func beforeOwnerCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, words := range map[string][][2]string{
		"bash":       {{"show explain close reopen assign --show-prompt", "show close reopen assign"}, {"show close reopen assign", "show close reopen"}, {"--note --to ", "--note "}},
		"zsh":        {{"show explain close reopen assign)' '--show-prompt'", "show close reopen assign)'"}, {"show close reopen assign", "show close reopen"}, {" '--to:value:'", ""}},
		"fish":       {{"show explain close reopen assign", "show close reopen assign"}, {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l show-prompt\n", ""}, {"show close reopen assign", "show close reopen"}, {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) incidents' -l to -x\n", ""}},
		"powershell": {{"'show', 'explain', 'close', 'reopen', 'assign', '--show-prompt'", "'show', 'close', 'reopen', 'assign'"}, {"'reopen', 'assign'", "'reopen'"}, {"'--note', '--to'", "'--note'"}},
	}[shell] {
		if strings.Count(out, words[0]) != 1 {
			t.Fatalf("%s has %q %d times", shell, words[0], strings.Count(out, words[0]))
		}
		out = strings.Replace(out, words[0], words[1], 1)
	}
	return out
}

func TestMCPReadsIncidents(t *testing.T) {
	e, address, asked := mcpEngine(t)
	tools := mcpTools(readerFor(address, "read-key"), false)
	if _, text, failed := useTool(t, tools, "list_incidents", `{}`); !failed || !strings.Contains(text, "switched off") {
		t.Error("an engine without incidents:", text)
	}
	id := withIncident(t, e, 190).ID
	data, text, failed := useTool(t, tools, "list_incidents", `{"state":"open"}`)
	if failed || len(rowsOf(data)) != 1 || rowsOf(data)[0].(map[string]any)["id"] != id {
		t.Error(text)
	}
	if data, text, failed := useTool(t, tools, "list_incidents", `{"state":"closed"}`); failed || len(rowsOf(data)) != 0 {
		t.Error(text)
	}
	data, text, failed = useTool(t, tools, "get_incident", `{"id":"`+id+`"}`)
	rows := rowsOf(data)
	if failed || data["rows_of_the_incident"] != 193. || len(rows) == 0 || len(rows) >= 193 || data["rows_left_out"] == nil || len(text) > maxMCPAnswer {
		t.Errorf("%v of %v rows, %d bytes", len(rows), data["rows_of_the_incident"], len(text))
	}
	if title := fmt.Sprint(rows[0].(map[string]any)["title"]); !strings.HasPrefix(title, "more 189") {
		t.Error("not the newest first:", title)
	}
	for tool, arguments := range map[string]string{"list_incidents": `{"state":"lost"}`, "get_incident": `{"id":"inc-000000000000"}`} {
		if _, text, failed := useTool(t, tools, tool, arguments); !failed {
			t.Error(tool, text)
		}
	}
	if _, text, failed := useTool(t, tools, "get_incident", `{"id":"`+id+`/close"}`); !failed || !strings.Contains(text, "no incident with this ID") {
		t.Error(text)
	}
	for _, request := range asked() {
		if !strings.HasPrefix(request, "GET ") {
			t.Error("not read-only:", request)
		}
	}
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	if _, text, failed := useTool(t, mcpTools(readerFor(old.URL, ""), false), "list_incidents", `{}`); !failed || !strings.Contains(text, "no incidents yet") {
		t.Error("an old engine:", text)
	}
}
