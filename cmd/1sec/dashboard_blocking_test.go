package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOverviewSaysWhetherBlockingWorks(t *testing.T) {
	for answer, want := range map[string]string{
		`{"works":true,"blocked_now":2}`:                                            "Blocking works   2 blocked now",
		`{"works":true,"blocked_now":0}`:                                            "Blocking works\n",
		`{"works":false,"problem":"it needs administrator rights","blocked_now":0}`: "Blocking off: it needs administrator rights",
	} {
		var f monitorFrame
		if err := json.Unmarshal([]byte(`{"enforcement":{"enabled":true,"dry_run":false,"blocking":`+answer+`}}`), &f.status); err != nil {
			t.Fatal(err)
		}
		if out := f.render(80, 30, monitorOptions{once: true}); !strings.Contains(out, want) {
			t.Errorf("%s: %q", answer, out)
		}
	}
	var old monitorFrame // an engine from before v0.6.9
	if out := old.render(80, 30, monitorOptions{once: true}); strings.Contains(out, "Block") {
		t.Errorf("claims something the engine did not say: %q", out)
	}
}

func TestOverviewShowsEqualAlertsOnce(t *testing.T) {
	f := monitorFrame{alerts: []monitorAlert{
		{"1", "LOW", "net", "Noise", "OPEN"}, {"2", "LOW", "net", "Noise", "OPEN"}, {"3", "LOW", "net", "Noise", "OPEN"}, {"4", "LOW", "net", "Noise", "OPEN"},
		{"5", "LOW", "net", "Noise", "RESOLVED"}, {"6", "HIGH", "auth", "Important", "OPEN"}}}
	out := f.render(80, 30, monitorOptions{once: true})
	if strings.Count(out, "Noise") != 2 || !strings.Contains(out, "4x Noise") || !strings.Contains(out, "Important") {
		t.Errorf("%q", out)
	}
	if full := f.render(80, 30, monitorOptions{once: true, full: true}); strings.Count(full, "Noise") != 5 {
		t.Errorf("the full report must list every row: %q", full)
	}
}
