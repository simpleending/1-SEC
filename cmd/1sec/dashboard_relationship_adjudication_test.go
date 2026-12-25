package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func candidateReadbackWire() (map[string]any, map[string]any, map[string]any) {
	g := map[string]any{"relationship": "request", "provenance": "authenticated_sensor_transport", "samples": 2, "recent_sequences": []int{8, 3}, "kinds": []string{"request", "network"}, "first_receipt": "2026-12-22T08:01:01Z", "last_receipt": "2026-12-22T08:03:01Z", "alert_ids": []string{"local"}}
	a := map[string]any{"retained": 4, "duplicate_ids": 8, "relationship_conflicts": 3, "retained_relationship_conflicts": 1, "missing_scope": 0, "evicted": 0, "unlinked_alerts": 0, "total_groups": 1, "groups": []any{g}}
	return map[string]any{"source_queue_drops": 0, "activity": a}, a, g
}
func renderCandidateFixture(t *testing.T, root map[string]any) string {
	t.Helper()
	b, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	renderRelationships(&out, b)
	return out.String()
}
func candidateHas(t *testing.T, got string, labels ...string) {
	t.Helper()
	for _, s := range labels {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in %s", s, got)
		}
	}
}
func TestRelationshipCandidatesSeparateTransportFromReview(t *testing.T) {
	for mode, label := range map[string]string{"authenticated_sensor_transport": "authenticated sensor transport", "reported": "reported", "local_polling": "local polling", "local_realtime": "local realtime"} {
		t.Run(mode, func(t *testing.T) {
			root, _, g := candidateReadbackWire()
			g["provenance"] = mode
			g["reviewer"] = "DO_NOT_PRINT_REVIEWER"
			g["externally_verified"] = true
			got := renderCandidateFixture(t, root)
			candidateHas(t, got, "1 shown / 1 returned / 1 reported", "candidate: request", "2 samples", "Transport: "+label, "Receipts (UTC): 2026-12-22T08:01:01Z to 2026-12-22T08:03:01Z", "Linked alert local", "Operator review: unknown", "external verification: unknown", "Review owner/revision and reviewed denominator: not supplied", "1/4 retained observations withheld", "3 since startup")
			if strings.Contains(got, "DO_NOT_PRINT") {
				t.Fatal("unexpected raw review field")
			}
		})
	}
}
func TestRelationshipConflictCountersDoNotTurnUnknownIntoZero(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		recent, life         any
		wantRecent, wantLife string
	}{
		{"explicit-zero", 0, 0, "0/4 retained observations withheld", "0 since startup"},
		{"absent", nil, nil, "retained count unknown", "since-startup count unknown"},
		{"older-partial", nil, 3, "retained count unknown", "3 since startup"},
		{"missing-total", 1, nil, "1/4 retained observations withheld", "since-startup count unknown"},
		{"malformed", "three", 3, "retained count unknown", "3 since startup"},
		{"over-retained", 5, 6, "retained count unknown", "6 since startup"},
		{"over-duplicates", 1, 9, "1/4 retained observations withheld", "since-startup count unknown"},
		{"retained-above-lifetime", 2, 1, "retained count unknown", "since-startup count unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, a, _ := candidateReadbackWire()
			if tc.recent != nil {
				a["retained_relationship_conflicts"] = tc.recent
			} else {
				delete(a, "retained_relationship_conflicts")
			}
			if tc.life != nil {
				a["relationship_conflicts"] = tc.life
			} else {
				delete(a, "relationship_conflicts")
			}
			got := renderCandidateFixture(t, root)
			candidateHas(t, got, tc.wantRecent, tc.wantLife, "candidate: request", "Operator review: unknown")
		})
	}
}
func TestRelationshipReadbackShowsBoundedCandidatesNotVerifiedIncidents(t *testing.T) {
	root, a, _ := candidateReadbackWire()
	a["retained"] = 80
	a["total_groups"] = 35
	rows := make([]any, 32)
	for i := range rows {
		_, _, row := candidateReadbackWire()
		row["recent_sequences"] = []int{80 - 2*i, 79 - 2*i}
		rows[i] = row
	}
	a["groups"] = rows
	got := renderCandidateFixture(t, root)
	candidateHas(t, got, "5 shown / 32 returned / 35 reported")
	if strings.Count(got, "candidate: request") != 5 {
		t.Fatal("display limit not retained")
	}
	root, a, _ = candidateReadbackWire()
	a["retained"] = 0
	a["total_groups"] = 0
	a["groups"] = []any{}
	a["relationship_conflicts"] = 0
	a["retained_relationship_conflicts"] = 0
	candidateHas(t, renderCandidateFixture(t, root), "0 shown / 0 returned / 0 reported", "0/0 retained observations withheld", "Operator review: unknown")
	root, _, g := candidateReadbackWire()
	g["relationship"] = "CONFIDENTIAL_KIND"
	g["kinds"] = []string{"CONFIDENTIAL_TAG"}
	g["provenance"] = "CONFIDENTIAL_OWNER"
	delete(g, "first_receipt")
	got = renderCandidateFixture(t, root)
	candidateHas(t, got, "candidate: unknown", "kinds: unknown", "Transport: unknown", "Receipt window: unknown")
	if strings.Contains(got, "CONFIDENTIAL") {
		t.Fatal("unexpected raw label")
	}
	g["first_receipt"] = "2026-12-22T09:01:01Z"
	candidateHas(t, renderCandidateFixture(t, root), "Receipt window: unknown")
	g["samples"] = 10
	candidateHas(t, renderCandidateFixture(t, root), "Incomplete group")
}
func TestRelationshipReadbackIsolatesMalformedRowsAndDoesNotGrantReview(t *testing.T) {
	root, a, g := candidateReadbackWire()
	a["total_groups"] = 2
	a["groups"] = []any{"malformed row", g}
	g["first_receipt"] = "not a date"
	root["status"] = "running"
	body, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, compact := range []bool{false, true} {
		var out bytes.Buffer
		renderCorrelationReport(&out, body, compact)
		candidateHas(t, out.String(), "Incomplete group", "candidate: request", "Receipt window: unknown", "Operator review: unknown", "Benign/false-positive assessment: unknown")
	}
}
