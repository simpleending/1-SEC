package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFileCoverageDenominatorAndViewLimits(t *testing.T) {
	var rows []map[string]any
	for i := 1; i <= 128; i++ {
		rows = append(rows, map[string]any{"slot": i, "kind": "auth", "reader_state": "unreported", "reason": "not_started"})
	}
	raw, err := json.Marshal(map[string]any{"schema": 1, "configuration": "declared", "declared": 129, "omitted": 1, "rows": rows})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	renderSourceLedger(&out, raw)
	got := out.String()
	for _, want := range []string{"Declared slots: 129; rows in engine reply: 128; rows shown: 12", "Additional rows hidden by this view: 116; slots omitted from engine reply: 1", "File lines are not events", "delivery, drops and backlog: unknown", "#12"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(got, "#13") || strings.Contains(got, "File lines: 0") {
		t.Fatal(got)
	}
}

func TestFileCoverageLocalCountsAndStageLimits(t *testing.T) {
	const checked = "2020-01-02T12:00:00Z"
	const last = "2020-01-02T11:59:59Z"
	row := func(slot int, r, why string, fields map[string]any) map[string]any {
		m := map[string]any{"slot": slot, "kind": "auth", "reader_state": r, "reason": why}
		for k, v := range fields {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name, want string
		m          map[string]any
	}{
		{"stale-historical-lines", "File lines: 17; unconfirmed lines: 3", row(1, "stale", "reader_check_overdue", map[string]any{"last_reader_check": checked, "last_line_at": last, "lines": 17, "unconfirmed_lines": 3})},
		{"measured-zero", "File lines: 0; unconfirmed lines: 0", row(1, "stale", "reader_check_overdue", map[string]any{"last_reader_check": checked, "lines": 0, "unconfirmed_lines": 0})},
		{"no-witness", "File lines: unknown", row(1, "unreported", "awaiting_first_check", nil)},
		{"impossible-counts", "File lines: unknown", row(1, "partial", "unconfirmed_input", map[string]any{"last_reader_check": checked, "last_line_at": last, "lines": 1, "unconfirmed_lines": 2})},
		{"no-confirmation-evidence", "File lines: unknown", row(1, "partial", "unconfirmed_input", map[string]any{"last_reader_check": checked, "last_line_at": last, "lines": 2, "unconfirmed_lines": 0})},
		{"receipt-after-check", "File lines: unknown", row(1, "stale", "reader_check_overdue", map[string]any{"last_reader_check": last, "last_line_at": checked, "lines": 2, "unconfirmed_lines": 1})},
		{"unsupported-stage", "File lines: unknown", row(1, "future", "unknown", map[string]any{"last_reader_check": checked, "last_line_at": last, "lines": 3, "unconfirmed_lines": 0})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.m["event_stages"] = map[string]any{"delivered": 913, "broker_acknowledged": 913}
			tc.m["path"] = "private-fixture-do-not-print"
			b, err := json.Marshal(map[string]any{"schema": 1, "configuration": "declared", "declared": 1, "omitted": 0, "reader_ttl_seconds": 15, "rows": []any{tc.m}})
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			renderSourceLedger(&out, b)
			got := out.String()
			if !strings.Contains(got, tc.want) || strings.Contains(got, "913") || strings.Contains(got, "private-fixture") || strings.Contains(got, "Source delivered") {
				t.Fatal(got)
			}
			if strings.Contains(tc.want, "unknown") && (strings.Contains(got, "unconfirmed lines: 0") || strings.Contains(got, "latest line not confirmed")) {
				t.Fatal(got)
			}
		})
	}
}

func TestFileCoverageMissingRowsNotMeasuredAsZero(t *testing.T) {
	for _, suffix := range []string{"", `,"rows":null`} {
		var out strings.Builder
		renderSourceLedger(&out, []byte(fmt.Sprintf(`{"schema":1,"configuration":"declared","declared":1,"omitted":1%s}`, suffix)))
		if got := strings.TrimSpace(out.String()); got != "File-source coverage: unknown" {
			t.Fatal(got)
		}
	}
}
