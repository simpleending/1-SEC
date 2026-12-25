package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const fixtureHistoryUnavailable = "Executor history unavailable; outcome unknown."
const fixtureHistoryEmpty = "No executor records returned for this view; outcome unknown."
const fixtureHistoryScope = "The original action's effect is unknown from these records"

func TestExecutorRecordReportsDistinguishReturnedRowsFromOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		unwanted          string
	}{
		{"accepted only", `{"status":"accepted","event_id":"fictional"}`, fixtureHistoryUnavailable, fixtureHistoryEmpty},
		{"wrong type", `{"records":{}}`, fixtureHistoryUnavailable, fixtureHistoryEmpty},
		{"null", `{"records":null}`, fixtureHistoryUnavailable, fixtureHistoryEmpty},
		{"contradictory count", `{"records":[],"count":1}`, fixtureHistoryUnavailable, fixtureHistoryEmpty},
		{"malformed count", `{"records":[],"count":"0"}`, fixtureHistoryUnavailable, fixtureHistoryEmpty},
		{"known empty", `{"records":[],"count":0}`, fixtureHistoryEmpty, "No enforcement actions"},
		{"omitted optional count", `{"records":[]}`, fixtureHistoryEmpty, fixtureHistoryUnavailable},
		{"reported success", `{"records":[{"status":"SUCCESS"}]}`, "SUCCESS", "effect verified"},
		{"missing row status", `{"records":[{}]}`, "unknown", "<nil>ms SUCCESS"},
		{"malformed row", `{"records":[null]}`, "unknown", "effect verified"},
		{"unrecognized status", `{"records":[{"status":"unexpected-private-status"}]}`, "unknown", "unexpected-private-status"},
		{"unrelated rollback", `{"records":[{"id":"a","status":"SUCCESS","rollback":{"id":"r","record_id":"b","attempt":"returned","effect":"verified"}}]}`, "effect unknown", "effect verified"},
		{"reported rollback only", `{"records":[{"id":"a","status":"SUCCESS","rollback":{"id":"r","record_id":"a","attempt":"returned","effect":"verified"}}]}`, "rollback returned, effect verified", "original action verified"},
		{"duplicate retained rows", `{"records":[{"id":"a","status":"PENDING"},{"id":"a","status":"PENDING"}],"count":2}`, "PENDING", "effect verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(tc.input), &payload); err != nil {
				t.Fatal(err)
			}
			var table, dashboard bytes.Buffer
			renderExecutorHistoryTable(&table, payload)
			fetch := func(path string) ([]byte, error) {
				if path == "/api/v1/enforce/history?limit=5" {
					return []byte(tc.input), nil
				}
				return nil, errors.New("fixture has no other view")
			}
			renderDashboardDetails(&dashboard, monitorStatus{}, fetch)
			for _, got := range []string{table.String(), dashboard.String()} {
				if !strings.Contains(got, tc.want) || strings.Contains(got, tc.unwanted) {
					t.Errorf("want %q, not %q: %s", tc.want, tc.unwanted, got)
				}
				if _, supplied := payload["records"].([]any); supplied && !strings.HasPrefix(tc.want, "No executor records") && !strings.HasPrefix(tc.want, "Executor history unavailable") {
					if !strings.Contains(got, fixtureHistoryScope) {
						t.Errorf("no explicit scope for reported rows: %s", got)
					}
				}
				if tc.name == "duplicate retained rows" && strings.Count(got, "PENDING") != 2 {
					t.Errorf("must display two reported rows, not invent a shared outcome: %s", got)
				}
			}
		})
	}
}

func TestExecutorRecordCountsAreLocalRecordsNotVerifiedActions(t *testing.T) {
	for _, tc := range []struct{ stats, want string }{
		{`{"total_records":2,"by_status":{"SUCCESS":1,"SKIPPED":1}}`, "SUCCESS:1"},
		{`{"total_records":0,"by_status":{}}`, "Executor records: 0"},
		{`{"total_records":1.5,"by_status":{}}`, "Executor record count unknown"},
		{`{"total_records":1,"by_status":{"SUCCESS":0.5}}`, "Executor status breakdown unavailable"},
	} {
		fetch := func(path string) ([]byte, error) {
			if path == "/api/v1/enforce/status" {
				return []byte(`{"enabled":false,"stats":` + tc.stats + `}`), nil
			}
			return nil, errors.New("fixture not supplied")
		}
		var out bytes.Buffer
		renderDashboardDetails(&out, monitorStatus{}, fetch)
		got := strings.Join(strings.Fields(out.String()), " ")
		if !strings.Contains(got, tc.want) || strings.Contains(got, "OK:") || !strings.Contains(got, fixtureHistoryUnavailable) {
			t.Errorf("missing %q or unqualified success: %s", tc.want, got)
		}
	}
}

func TestExecutorRecordCountPartitionUsesOneRetainedSnapshot(t *testing.T) {
	const conflict = "Executor record count and status breakdown inconsistent; counts unknown."
	for _, tc := range []struct{ name, payload, want, not string }{
		{"over", `{"stats":{"total_records":0,"by_status":{"SUCCESS":1}}}`, conflict, "SUCCESS:1"},
		{"under", `{"stats":{"total_records":3,"by_status":{"SUCCESS":1}}}`, conflict, "Executor records:"},
		{"empty contradictory", `{"stats":{"total_records":2,"by_status":{}}}`, conflict, "Executor records:"},
		{"wide over", `{"stats":{"total_records":9007199254740991,"by_status":{"SUCCESS":9007199254740991,"SKIPPED":1}}}`, conflict, "Executor records:"},
		{"disabled older response", `{"enabled":false,"stats":{"total_records":0}}`, "Executor records: 0 Executor status breakdown not reported.", "SUCCESS:"},
		{"known empty", `{"enabled":true,"dry_run":true,"stats":{"total_records":0,"by_status":{}}}`, "Executor records: 0", "inconsistent"},
		{"no stats", `{"enabled":false}`, "Executor record count unknown", "Executor records: 0"},
		{"missing total", `{"stats":{"by_status":{"SUCCESS":1}}}`, "Executor record count unknown", "SUCCESS:1"},
		{"invalid map", `{"stats":{"total_records":1,"by_status":null}}`, "Executor records: 1 Executor status breakdown unavailable.", "SUCCESS:"},
		{"invalid bucket", `{"stats":{"total_records":1,"by_status":{"SUCCESS":-1}}}`, "Executor records: 1 Executor status breakdown unavailable.", "SUCCESS:"},
		{"unknown matching status", `{"stats":{"total_records":1,"by_status":{"private-fixture-label":1}}}`, "includes an unrecognized status", "private-fixture-label"},
		{"known subset exceeds total despite malformed bucket", `{"stats":{"total_records":0,"by_status":{"SUCCESS":1,"SKIPPED":null}}}`, conflict, "Executor records:"},
		{"known subset fits with malformed bucket", `{"stats":{"total_records":3,"by_status":{"SUCCESS":1,"SKIPPED":null}}}`, "Executor records: 3 Executor status breakdown unavailable.", "SUCCESS:"},
		{"valid partition", `{"stats":{"total_records":3,"by_status":{"SKIPPED":2,"SUCCESS":1}}}`, "Executor statuses: SKIPPED:2 SUCCESS:1", "inconsistent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			renderDashboardDetails(&out, monitorStatus{}, func(path string) ([]byte, error) {
				if path == "/api/v1/enforce/status" {
					return []byte(tc.payload), nil
				}
				return nil, errors.New("fixture not supplied")
			})
			got := strings.Join(strings.Fields(out.String()), " ")
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) {
				t.Errorf("want %q, not %q: %s", tc.want, tc.not, got)
			}
		})
	}
}
