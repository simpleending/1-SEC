package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDashboardCoverage(t *testing.T) {
	now := time.Date(2026, 12, 19, 9, 1, 0, 0, time.UTC)
	old := now.Add(-time.Minute)
	future := now.Add(time.Minute)
	enabled := true
	var s monitorStatus
	if err := json.Unmarshal([]byte(healthyMonitorStatus), &s); err != nil {
		t.Fatal(err)
	}
	s.Modules = s.Modules[:0]
	names := builtinModuleNames()
	if len(names) != 16 || len(inputAdvice) != len(names) {
		t.Fatal("module advice drift")
	}
	var out bytes.Buffer
	for k := range names {
		if inputAdvice[k] == "" {
			t.Fatal(k)
		}
		data, _ := json.Marshal(map[string]any{"modules": []any{map[string]any{"name": k, "enabled": true, "input_summary": core.InputSummary{}}}})
		if err := json.Unmarshal(data, &s); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if !strings.Contains(selectedEvidence(s, now, &out), "no samples 1") || !strings.Contains(out.String(), inputAdvice[k]) {
			t.Fatal(k, out.String())
		}
	}
	s.Modules[0].Enabled = &enabled
	s.SnapshotTime, _ = json.Marshal(now)
	for _, tc := range []struct {
		last     *time.Time
		expected string
	}{{&old, "gaps since start 1"}, {&future, "unknown 1"}, {nil, "unknown 1"}} {
		s.Modules[0].Input, _ = json.Marshal(core.InputSummary{Samples: 2, Missing: 1, Reported: 1, Last: core.InputReported, LastReceipt: tc.last})
		out.Reset()
		if !strings.Contains(selectedEvidence(s, now.Add(-72*time.Hour), &out), tc.expected) {
			t.Fatal(tc)
		}
		if tc.last == &old && !strings.Contains(out.String(), "1m0s at engine snapshot") {
			t.Fatal(out.String())
		}
	}
}
func TestDashboardFileReaders(t *testing.T) {
	for _, raw := range []string{"{}", `{"active":1}`, `{"active":0,"waiting_for_line":1,"impaired":0,"starts":1,"interruptions":0,"reopens":0,"lines":0,"unconfirmed_lines":0,"unfinished_at_boundary":0}`} {
		if !strings.Contains(fileReaderStatus([]byte(raw), nil), "unknown") {
			t.Fatal(raw)
		}
	}
	files := `{"active":2,"waiting_for_line":1,"impaired":1,"starts":2,"interruptions":3,"reopens":1,"lines":2,"unconfirmed_lines":1,"unfinished_at_boundary":1,"last_line_receipt":"2026-12-21T12:00:00Z"}`
	reader := func(ctx context.Context, path string) ([]byte, error) {
		if path == statusPath {
			return []byte(`{"file_readers":` + files + "," + healthyMonitorStatus[1:]), nil
		}
		return monitorFixture(ctx, path)
	}
	var out bytes.Buffer
	if err := watchMonitor(context.Background(), &out, reader, monitorOptions{once: true, full: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"impaired 1", "waiting 1", "unconfirmed 1", "3 interruptions", "2026-12-21T12:00:00Z", "downstream delivery remain unknown"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestSelectedEvidenceUsesOnlySnapshotClock(t *testing.T) {
	for _, tc := range []struct{ name, timestamp, check, detail string }{
		{"engine-now", `"2026-12-19T09:00:30Z"`, "gaps since start 1", "30s at engine snapshot"},
		{"legacy", "", "gaps since start 1", "receipt age unknown"},
		{"invalid", `"bad"`, "gaps since start 1", "receipt age unknown"},
		{"receipt-after-snapshot", `"2026-12-19T08:59:59Z"`, "unknown 1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := fixtureInputView(t, tc.timestamp, selectedFixtureModules())
			var first, second bytes.Buffer
			one := selectedEvidence(status, time.Unix(0, 0), &first)
			two := selectedEvidence(status, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), &second)
			if one != two || first.String() != second.String() {
				t.Fatal("client clock influenced source receipt evidence", one, two, first.String(), second.String())
			}
			if !strings.Contains(one, tc.check) || (tc.detail != "" && !strings.Contains(first.String(), tc.detail)) {
				t.Fatal(one, first.String())
			}
		})
	}
}

// Exercise the final terminal frame, not just the unbounded summary string.
func TestInputEvidenceCompactAgeSurvivesTerminalWidth(t *testing.T) {
	for _, count := range []int{1, 16} {
		modules := make([]map[string]any, count)
		for i := range modules {
			modules[i] = map[string]any{"name": fmt.Sprintf("example_%d", i), "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)}
		}
		f := monitorFrame{status: fixtureInputView(t, "", modules)}
		got := f.render(80, 24, monitorOptions{terminal: true})
		want := fmt.Sprintf("receipt age unknown %d", count)
		if !strings.Contains(got, want) || !strings.Contains(got, fmt.Sprintf("gaps since start %d", count)) {
			t.Fatalf("80-column frame lost receipt uncertainty or gap count: %q", got)
		}
	}
}

func TestInputEvidenceRosterAbsenceVersusEmpty(t *testing.T) {
	for _, tc := range []struct{ raw, want, reject string }{
		{`{}`, "module roster not reported", "empty module roster"},
		{`{"modules":null}`, "module roster not reported", "empty module roster"},
		{`{"modules":[]}`, "empty module roster", "module roster not reported"},
	} {
		var s monitorStatus
		if err := json.Unmarshal([]byte(tc.raw), &s); err != nil {
			t.Fatal(err)
		}
		var report strings.Builder
		renderInputSummary(&report, s)
		f := monitorFrame{status: s}
		for _, got := range []string{report.String(), f.render(80, 24, monitorOptions{terminal: true})} {
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.reject) || strings.Contains(got, "no samples 0") {
				t.Errorf("roster for %s: %s", tc.raw, got)
			}
		}
	}
}

func TestInputEvidenceInventoryIndependentOfUnusableReceipt(t *testing.T) {
	const inventory = `{"expected":3,"reported_matches":1,"different":0,"unknown":2,"stale":1}`
	const receipt = "2026-12-19T10:00:00+01:00"
	for _, tc := range []struct{ name, at, inv, want string }{
		{"future", receipt, inventory, "3 expected, 1 reported matches, 0 different, 2 unknown (1 stale)"},
		{"invalid", "not-a-time", inventory, "3 expected, 1 reported matches, 0 different, 2 unknown (1 stale)"},
		{"zero", "0001-01-01T00:00:00Z", inventory, "3 expected, 1 reported matches, 0 different, 2 unknown (1 stale)"},
		{"invalid-inventory", receipt, `{"expected":3}`, "inventory unknown"},
		{"no-inventory", receipt, "null", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(selectedInputFixture[:len(selectedInputFixture)-1], receipt, tc.at, 1) + `,"inventory":` + tc.inv + "}"
			s := fixtureInputView(t, `"2026-12-19T08:59:59Z"`, []map[string]any{{"name": "example", "enabled": true, "input_summary": json.RawMessage(raw)}})
			var b strings.Builder
			renderInputSummary(&b, s)
			got := b.String()
			if !strings.Contains(got, "input evidence unknown") || !strings.Contains(got, "receipt age at engine snapshot: unknown") ||
				strings.Contains(got, "3/4 reported") || strings.Contains(got, "    received ") {
				t.Fatalf("unusable receipt promoted: %s", got)
			}
			if tc.want != "" && strings.Count(got, tc.want) != 1 || tc.want == "" && strings.Contains(got, "inventory") {
				t.Fatalf("wrong independent inventory: %s", got)
			}
		})
	}
}
