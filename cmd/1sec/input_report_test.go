package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const inputTestClock = "2026-12-28T08:00:00Z"

func sampleReceipt(at string) string {
	return fmt.Sprintf(`{"samples":2,"reported":1,"missing":1,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,"last":"reported","last_receipt":%q}`, at)
}

func sampleRoster(names []string, summary string) string {
	var rows []string
	for _, name := range names {
		rows = append(rows, fmt.Sprintf(`{"name":%q,"enabled":true,"description":"private-description","input_summary":%s}`, name, summary))
	}
	return fmt.Sprintf(`{"version":"v","status":"running","bus_connected":true,"modules_total":%d,"alerts_total":0,"timestamp":%q,"private":"private-content","modules":[%s]}`, len(rows), inputTestClock, strings.Join(rows, ","))
}

func TestInputWindows(t *testing.T) {
	windows := inputWindows{}
	for _, bad := range []string{"api_fortress", "custom=1m", "api_fortress=0s", "api_fortress=-4s", "api_fortress=250ms", "api_fortress=1d", "api_fortress=3m=3m"} {
		if windows.add(bad) == nil {
			t.Fatal(bad)
		}
	}
	if windows.add("api_fortress=5m") != nil || windows.add("api_fortress=10m") == nil {
		t.Fatal(windows)
	}
	for _, tc := range []struct{ at, state, window string }{
		{"2026-12-28T07:55:00Z", "reported", "within"},
		{"2026-12-28T08:54:59.999999999+01:00", "reported", "overdue"},
		{"2026-12-28T08:00:00.01Z", "unknown", "unknown"},
		{"0001-01-01T00:00:00Z", "unknown", "unknown"},
	} {
		var s monitorStatus
		if err := json.Unmarshal([]byte(sampleRoster([]string{"api_fortress"}, sampleReceipt(tc.at))), &s); err != nil {
			t.Fatal(err)
		}
		r := summarizeInputs("demo", s, windows)
		if len(r.Modules) != 16 || r.Expected != 1 {
			t.Fatal(r)
		}
		for _, row := range r.Modules {
			if row.Module == "api_fortress" {
				if row.State != tc.state || row.Timing != tc.window {
					t.Errorf("%s: %+v", tc.at, row)
				}
			} else if row.State != "absent" || row.Timing != "unset" {
				t.Fatal(row)
			}
		}
	}
}

func TestInputReportCatalogAndFormats(t *testing.T) {
	var names []string
	w := inputWindows{}
	for _, m := range allModules {
		names = append(names, m.Name)
		w[m.Name] = time.Second
	}
	a := sampleRoster(names, sampleReceipt("2026-12-28T07:59:01Z"))
	b := sampleRoster([]string{"network_guardian", "network_guardian", "api_fortress", "custom"}, "null")
	body := fmt.Sprintf(`[{"label":"site-A","snapshot":%s},{"label":"site-B","snapshot":%s}]`, a, b)
	report, err := readInputReport(strings.NewReader(body), w)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Engines) != 2 || report.Engines[0].Overdue != 16 || report.Engines[1].Unknown != 16 || report.Engines[1].Other != 1 {
		t.Fatal(report)
	}
	for _, row := range report.Engines[0].Modules {
		if row.State != "reported" || row.Age != "59s" || row.Gaps == nil || *row.Gaps != 1 || row.Advice == "" {
			t.Fatal(row)
		}
	}
	for _, kind := range []string{"json", "csv", "table", "html"} {
		var buf bytes.Buffer
		if err := writeInputReport(&buf, report, kind); err != nil {
			t.Fatal(err)
		}
		raw := buf.String()
		if strings.Contains(raw, "private-") || strings.Contains(raw, "custom") || !strings.Contains(raw, "site-A") || !strings.Contains(raw, "site-B") {
			t.Fatal(kind)
		}
		for _, n := range names {
			if !strings.Contains(raw, n) {
				t.Fatal(kind, n)
			}
		}
		switch kind {
		case "json":
			if !json.Valid(buf.Bytes()) {
				t.Fatal(kind)
			}
		case "csv":
			rows, err := csv.NewReader(&buf).ReadAll()
			if err != nil || len(rows) != 33 {
				t.Fatal(err, len(rows))
			}
		case "html":
			if strings.Contains(raw, "<script") || strings.Contains(raw, "https://") || strings.Count(raw, `scope="row"`) != 32 || !strings.Contains(raw, "<caption>") {
				t.Fatal("HTML scope")
			}
		}
	}
}

func TestInputReportRejectsAmbiguity(t *testing.T) {
	ok := sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock))
	entry := `{"label":"A","snapshot":` + ok + "}"
	for i, body := range []string{"", "[]", "null", ok + ok, "[" + entry + "," + entry + "]", "[" + strings.Replace(entry, `"A"`, `"=label"`, 1) + "]",
		strings.Replace(ok, `"enabled":true`, `"enabled":false,"enabled":true`, 1), strings.Replace(ok, `"reported":1`, `"reported":0,"Reported":1`, 1),
		strings.Replace(ok, `"modules_total":1`, `"modules_total":3`, 1), ok + strings.Repeat(" ", operatorStatusLimit)} {
		if _, err := readInputReport(strings.NewReader(body), nil); err == nil {
			t.Error("accepted", i)
		}
	}
}

func TestInputReportObjectKeys(t *testing.T) {
	for _, s := range []string{
		`[{"name":"first"},{"name":"second"}]`,
		`{"labels":[{"sample":"a\"b\\c"}],"first":{"label":"x"},"second":{"label":"x"}}`,
		`{"":"[{}]:","x":"\"foo\":1","other":["foo",{"foo":2}]}`,
		strings.Repeat("[", 48) + strings.Repeat("]", 48),
	} {
		if !unambiguousInputs([]byte(s)) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, s := range []string{
		`[{"name":"a","na\u006de":"b"}]`,
		`{"K":1,"\u212a":1}`,
		`{"missing":false,"mi\u017Fsing":true}`,
		`{"nested":{"x":0,"X":3}}`,
		`{"a":[1],"a" : [2]}`,
		`{"a":"unterminated}`,
		strings.Repeat("[", 49) + strings.Repeat("]", 49),
	} {
		if unambiguousInputs([]byte(s)) {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestInputHelpLookup(t *testing.T) {
	for _, q := range []string{"input coverage", "receipt-age", "inputs", "input report", "input_gaps", "fleet report", "offline report", "compare snapshots", "fleet changes", "input changes", "by-module", "module counts", "counts only"} {
		msg := finderHelp(q, nil, nil)
		for _, s := range []string{"1sec status --inputs", "--inputs-stdin", "--by-module", "--format html", "1sec help status", "1 match"} {
			if !strings.Contains(msg, s) {
				t.Fatal(q, msg)
			}
		}
		for _, line := range strings.Split(msg, "\n") {
			if len(line) > 23 {
				t.Fatal(line)
			}
		}
	}
}
