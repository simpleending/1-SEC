package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDashboardCoverage(t *testing.T) {
	now := time.Now().UTC()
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
	for _, tc := range []struct {
		last     *time.Time
		expected string
	}{{&old, "gaps since start 1"}, {&future, "unknown 1"}, {nil, "unknown 1"}} {
		s.Modules[0].Input, _ = json.Marshal(core.InputSummary{Samples: 2, Missing: 1, Reported: 1, Last: core.InputReported, LastReceipt: tc.last})
		out.Reset()
		if !strings.Contains(selectedEvidence(s, now, &out), tc.expected) {
			t.Fatal(tc)
		}
		if tc.last == &old && !strings.Contains(out.String(), "1m0s") {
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
