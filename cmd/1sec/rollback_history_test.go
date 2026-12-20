package main

import "testing"

func TestRollbackHistoryNote(t *testing.T) {
	row := map[string]any{"id": "a", "status": "SUCCESS"}
	if rollbackHistoryNote(row) != "" {
		t.Fatal("legacy record changed")
	}
	r := map[string]any{"id": "receipt", "record_id": "a", "effect": "unknown"}
	row["rollback"] = r
	for _, state := range []string{"returned", "failed", "in_progress"} {
		r["attempt"] = state
		if got := rollbackHistoryNote(row); got != " | rollback "+state+", effect unknown" || row["status"] != "SUCCESS" {
			t.Fatal(got)
		}
	}
	r["effect"] = "verified"
	r["attempt"] = "returned"
	if got := rollbackHistoryNote(row); got != " | rollback returned, effect verified" {
		t.Fatal(got)
	}
	r["record_id"] = "elsewhere"
	if got := rollbackHistoryNote(row); got != " | rollback unknown, effect unknown" {
		t.Fatal(got)
	}
}
