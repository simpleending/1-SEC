package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestStatusShowsWindowsLogProblems(t *testing.T) {
	show := func(body string) string {
		var status map[string]any
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		writeWindowsLogs(&b, status)
		return b.String()
	}
	for _, body := range []string{`{}`, `{"windows_logs":null}`, `{"windows_logs":"x"}`} {
		if got := show(body); got != "" {
			t.Errorf("%s shows %q", body, got)
		}
	}
	got := show(`{"windows_logs":{"auditing_known":true,"not_audited":["processes"],"logs":[
		{"log":"Security","state":"no_rights","detail":"Only an administrator may read this log.\u001b[2J"},
		{"log":"System","state":"reading","records":9,"events":2,"gaps":1,"missing_records":40,"last_gap":"overwritten","cut_scripts":3}]}}`)
	for _, want := range []string{"no rights", "Only an administrator", "System", "at least 40 records", "3 scripts were checked only in part", "Audit Process Creation"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in %s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[2J") {
		t.Error("a control sequence reaches the terminal")
	}
	if got := show(`{"windows_logs":{"logs":[],"not_audited":[]}}`); !strings.Contains(got, "needs administrator rights") {
		t.Errorf("unknown auditing is not shown: %s", got)
	}
}
