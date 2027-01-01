package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

func beforeCheckReportCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	out = withoutOnce(t, out, map[string]string{"bash": " --aws", "zsh": " '--aws'", "powershell": ", '--aws'",
		"fish": "complete -c 1sec -n 'contains -- (__fish_nth_token 1) check' -l aws -d 'Show the last AWS result of the engine'\n"}[shell])
	return strings.Replace(out, "table json csv html sarif", "table json csv sarif", 1)
}

func readCSV(t *testing.T, text string) [][]string {
	t.Helper()
	rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCheckReportsAsPageAndTable(t *testing.T) {
	files := &filecheck.Report{Read: map[string]int{"Kubernetes": 2}, Summary: filecheck.Counts{Pass: 1, Fail: 1, Unknown: 1, Skipped: 1},
		Checks: map[string]filecheck.Counts{"k8s-clean": {Pass: 3}, "k8s-mixed": {Pass: 1, Fail: 1}},
		Findings: []filecheck.Finding{
			{Check: "k8s-later", Status: filecheck.Unknown, Severity: "low", Title: "Later", Resource: "pod b", Detail: "is filled in later"},
			{Check: "k8s-mixed", Status: filecheck.Fail, Severity: "high", Title: "Too much", File: "a<b>.yaml", Line: 7, Resource: "=cmd|'/c x'!A1", Detail: "<script>alert(1)</script>\x1b[2J", Why: "because", Fix: "change it"},
			{Check: "k8s-known", Status: filecheck.Skipped, Severity: "low", Title: "Known", Resource: "pod c", Detail: "open", Reason: "on purpose"},
		}, Notes: []filecheck.Note{{File: "big.yaml", Text: "is too large", Incomplete: true}}}
	var page, table bytes.Buffer
	if err := writeCheckReport(&page, "html", fileReport("Settings in deployment files", files)); err != nil {
		t.Fatal(err)
	}
	checkSavedBrand(t, page.String())
	text := page.String()
	for _, want := range []string{"&lt;script&gt;", "a&lt;b&gt;.yaml:7", "To change", "Unknown: could not be decided", "Accepted: on purpose", "big.yaml: is too large", "k8s-clean", "default-src 'none'"} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(text, "<script") || strings.Contains(text, "\x1b") || strings.Index(text, "Too much") > strings.Index(text, "Later") {
		t.Error("the page runs foreign text, shows control characters or puts failures last")
	}
	if err := writeCheckReport(&table, "csv", fileReport("Settings in deployment files", files)); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, table.String())
	if len(rows) != 6 || rows[1][0] != "fail" || rows[1][4] != "a<b>.yaml:7" || strings.HasPrefix(rows[1][5], "=") || rows[4][2] != "k8s-clean" || rows[5][0] != "not read" {
		t.Errorf("table: %q", rows)
	}

	page.Reset()
	host := hostReport([]hostcheck.Result{{ID: "firewall", Title: "Firewall is on", Status: hostcheck.Pass}, {ID: "updates", Title: "Updates", Status: hostcheck.Unknown, Detail: "no answer"}}, false)
	if err := writeCheckReport(&page, "html", host); err != nil {
		t.Fatal(err)
	}
	if text := page.String(); !strings.Contains(text, "firewall: Firewall is on") || !strings.Contains(text, "without administrator rights") || strings.Contains(text, `<div class="tags"></div>`) {
		t.Error("the page about the computer is not complete")
	}
}

func TestCheckAWSShowsTheEngineResult(t *testing.T) {
	status := `{"aws_posture":[{"state":"current","account_id":"111122223333","last_scan":"2027-01-01T08:00:00Z","open_total":120,"accepted_total":1,
"checks":[{"finding":"sg_open","title":"Open port","result":"fail","open":1},{"finding":"root_mfa","title":"MFA","result":"unknown","refused_calls":["iam:GetAccountSummary"]},{"finding":"trail","title":"Trail","result":"pass"}],
"open":[{"finding":"sg_open","severity":"HIGH","region":"eu-west-1","resource":"sg-1","detail":"port 22 is open","confirmed":false,"fix_commands":["aws ec2 revoke-security-group-ingress --group-id sg-1"]}],
"accepted":[{"finding":"sg_open","severity":"LOW","region":"eu-west-1","resource":"sg-2","reason":"public website","until":"2027-06-30"}]}]}`
	accounts, err := readAWSPosture([]byte(status))
	if err != nil {
		t.Fatal(err)
	}
	for format, want := range map[string][]string{
		"table": {"sg-1", "HIGH", "iam:GetAccountSummary", "public website", "1 pass, 1 fail, 1 unknown", "119 more open findings"},
		"csv":   {"revoke-security-group-ingress", "fail,high,sg_open,Open port,111122223333 eu-west-1,sg-1", "119 more"},
		"html":  {"revoke-security-group-ingress", "Could not be read again", "sg-2", "119 more"},
		"json":  {`"account_id": "111122223333"`},
	} {
		var b bytes.Buffer
		code, err := writeAWSPosture(&b, format, accounts)
		if err != nil || code != 1 {
			t.Fatalf("%s: code %d, %v", format, code, err)
		}
		for _, text := range want {
			if !strings.Contains(strings.ToLower(b.String()), strings.ToLower(text)) {
				t.Errorf("%s lacks %q:\n%s", format, text, b.String())
			}
		}
		if format == "json" && !json.Valid(b.Bytes()) {
			t.Error("no JSON")
		}
	}
	accounts[0].Checks, accounts[0].Open, accounts[0].OpenTotal = accounts[0].Checks[2:], nil, 0
	if code, _ := writeAWSPosture(&bytes.Buffer{}, "table", accounts); code != 0 {
		t.Errorf("code %d without a finding", code)
	}
	accounts[0].State = "stale"
	if code, _ := writeAWSPosture(&bytes.Buffer{}, "table", accounts); code != 2 {
		t.Errorf("code %d for an old scan", code)
	}
	if _, err := readAWSPosture([]byte(`{}`)); err == nil {
		t.Error("no result must be an error")
	}
}
