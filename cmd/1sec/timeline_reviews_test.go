package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func journalFixture(id int, verdict, at string) map[string]any {
	return map[string]any{"alert_id": reviewID(id), "module": "api_fortress", "type": "synthetic", "severity": "HIGH", "verdict": verdict, "reviewer_kind": "operator", "reviewer": "private-operator", "note": "private-note", "at": at}
}

func journalSource(label string, records []map[string]any, reviews ...map[string]any) map[string]any {
	s := reviewSource("lab", label, records...)
	s["review_snapshot"] = map[string]any{"enabled": true, "available": true, "reviews": reviews}
	return s
}

const journalClock = "2026-12-29T20:10:00Z"

func TestTimelineReviewJoin(t *testing.T) {
	a := reviewFixture(1, reviewClock, 101)
	a["status"] = "FALSE_POSITIVE"
	b := reviewFixture(2, reviewClock, 102)
	b["status"] = "ACKNOWLEDGED"
	c := reviewFixture(3, reviewClock, 103)
	c["status"] = "FALSE_POSITIVE"
	early := journalFixture(1, "ACKNOWLEDGED", "2026-12-29T20:03:00Z")
	late := journalFixture(1, "FALSE_POSITIVE", journalClock)
	shared := journalFixture(2, "ACKNOWLEDGED", journalClock)
	shared["reviewer_kind"] = "shared_key"
	outside := journalFixture(3, "FALSE_POSITIVE", journalClock)
	first := journalSource("alpha", []map[string]any{a, b}, late, shared, early, late, outside)
	other := reviewSource("lab", "beta", c)
	r := readReview(t, []any{first, other})
	if len(r.ReviewScopes) != 1 || len(r.ReviewScopes[0].Modules) != 16 {
		t.Fatal(r.ReviewScopes)
	}
	scope := r.ReviewScopes[0]
	if scope.Alerts != 3 || scope.Matched != 2 || scope.Disputed != 0 || scope.Missing != 1 || scope.FalsePositive != 1 || scope.SharedKey != 1 {
		t.Fatal(scope)
	}
	if r.Sources[0].Journal.OutsidePage != 1 || r.Sources[0].Journal.Records != 5 || r.Alerts[2].Decision != nil {
		t.Fatal(r.Sources, r.Alerts)
	}
	if v := r.Alerts[0].Decision; v == nil || v.State != "matched" || v.At != journalClock || v.Records != 3 || v.Kind != "operator" {
		t.Fatal(v)
	}
	reverse := journalSource("alpha", []map[string]any{b, a}, early, late, outside, shared, late)
	if !reflect.DeepEqual(r, readReview(t, []any{other, reverse})) {
		t.Fatal("order changed the result")
	}
	for _, f := range []string{"table", "html", "json"} {
		var out bytes.Buffer
		if err := renderTimeline(&out, r, f); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "private-") || !strings.Contains(out.String(), "FALSE_POSITIVE") || !strings.Contains(out.String(), "api_fortress") {
			t.Fatal(f)
		}
		if f != "json" && (!strings.Contains(out.String(), "Review evidence") || !strings.Contains(out.String(), "2 of 3") || !strings.Contains(out.String(), "1 outside") || !strings.Contains(out.String(), "Shared key")) {
			t.Fatal(f, "missing evidence label")
		}
	}
}

func TestTimelineReviewConflicts(t *testing.T) {
	a := reviewFixture(1, reviewClock, 101)
	a["status"] = "FALSE_POSITIVE"
	v := journalFixture(1, "FALSE_POSITIVE", journalClock)
	for _, tc := range []struct{ field, value, state string }{
		{"at", "bad", "invalid_record"}, {"at", "2026-12-29T19:59:59Z", "invalid_record"},
		{"module", "other", "invalid_record"}, {"type", "other", "invalid_record"}, {"severity", "LOW", "invalid_record"},
		{"verdict", "fake", "invalid_record"}, {"reviewer_kind", "private-untrusted", "invalid_record"},
		{"verdict", "OPEN", "conflicting_records"}, {"reviewer_kind", "shared_key", "conflicting_records"},
	} {
		b := journalFixture(1, "FALSE_POSITIVE", "2026-12-29T21:10:00+01:00")
		b[tc.field] = tc.value
		r := readReview(t, []any{journalSource("node", []map[string]any{a}, v, b)})
		if d := r.Alerts[0].Decision; d == nil || d.State != tc.state || d.At != "" || d.Verdict != "" {
			t.Fatal(tc, d)
		}
		if x := r.ReviewScopes[0]; x.Matched != 0 || x.Disputed != 1 || x.FalsePositive != 0 || x.Missing != 0 || r.ReviewRows() != 1 {
			t.Fatal(tc, x)
		}
	}
	a["status"] = "RESOLVED"
	r := readReview(t, []any{journalSource("node", []map[string]any{a}, v)})
	if d := r.Alerts[0].Decision; d.State != "status_mismatch" || d.Verdict != "FALSE_POSITIVE" || r.ReviewScopes[0].FalsePositive != 0 {
		t.Fatal(d)
	}
}

func TestTimelineReviewAvailability(t *testing.T) {
	a := reviewFixture(1, reviewClock, 101)
	plain := readReview(t, reviewPage(a))
	if len(plain.ReviewScopes) != 0 || plain.Alerts[0].Decision != nil {
		t.Fatal(plain)
	}
	for _, state := range []string{"disabled", "unavailable", "unknown", "available"} {
		s := journalSource("alpha", []map[string]any{a})
		j := s["review_snapshot"].(map[string]any)
		switch state {
		case "disabled":
			j["enabled"] = false
			delete(j, "available")
			j["reviews"] = []any{}
		case "unknown":
			delete(j, "available")
			j["reviews"] = []any{journalFixture(1, "OPEN", journalClock)}
		case "unavailable":
			j["available"] = false
			j["reviews"] = []any{journalFixture(1, "OPEN", journalClock)}
		}
		r := readReview(t, []any{s})
		if r.Sources[0].Journal.State != state || r.ReviewScopes[0].Missing != 1 || r.ReviewScopes[0].Matched != 0 || r.Alerts[0].Decision != nil {
			t.Fatal(state, r)
		}
	}
	for _, v := range []any{nil, map[string]any{}, map[string]any{"enabled": true}, map[string]any{"enabled": false, "reviews": []any{journalFixture(1, "OPEN", journalClock)}}, map[string]any{"enabled": true, "available": true, "reviews": make([]int, 1001)}} {
		s := journalSource("alpha", []map[string]any{a})
		s["review_snapshot"] = v
		raw, _ := json.Marshal([]any{s})
		var b bytes.Buffer
		if runTimeline(nil, bytes.NewReader(raw), &b) == nil || b.Len() > 0 {
			t.Fatal("accepted malformed review page")
		}
	}
}

func TestTimelineReviewEveryModule(t *testing.T) {
	var rows, decisions []map[string]any
	for i, m := range allModules {
		a := reviewFixture(i+1, reviewClock, i+100)
		a["module"] = m.Name
		d := journalFixture(i+1, "OPEN", journalClock)
		d["module"] = m.Name
		rows = append(rows, a)
		decisions = append(decisions, d)
	}
	other := journalSource("alpha", rows, decisions...)
	other["scope"] = "other"
	r := readReview(t, []any{other, journalSource("alpha", rows, decisions...)})
	if len(r.ReviewScopes) != 2 || r.ReviewScopes[0].Scope != "lab" || r.ReviewScopes[1].Scope != "other" {
		t.Fatal(r.ReviewScopes)
	}
	for _, scope := range r.ReviewScopes {
		if scope.Matched != 16 || len(scope.Modules) != 16 {
			t.Fatal(scope)
		}
		for i, m := range scope.Modules {
			if m.Module != allModules[i].Name || m.Matched != 1 || m.Alerts != 1 || m.FalsePositive != 0 {
				t.Fatal(i, m)
			}
		}
	}
}

func TestTimelineReviewJournalLimit(t *testing.T) {
	var records []map[string]any
	for i := 1; i <= 1000; i++ {
		v := journalFixture(i, "OPEN", journalClock)
		v["note"] = fmt.Sprintf("synthetic-%03d", i)
		records = append(records, v)
	}
	s := journalSource("node", []map[string]any{reviewFixture(1, reviewClock, 100)}, records...)
	r := readReview(t, []any{s})
	if j := r.Sources[0].Journal; j.Records != 1000 || j.OutsidePage != 999 || r.ReviewScopes[0].Matched != 1 {
		t.Fatal(j)
	}
}

func TestTimelineReviewEvidenceNavigation(t *testing.T) {
	a, b := reviewFixture(1, reviewClock, 10), reviewFixture(2, reviewClock, 11)
	a["status"] = "RESOLVED"
	s := journalSource("alpha", []map[string]any{a, b}, journalFixture(1, "RESOLVED", journalClock), journalFixture(2, "ACKNOWLEDGED", journalClock))
	r := readReview(t, []any{s})
	if g := r.ReviewScopes[0]; g.Resolved != 1 || g.Acknowledged != 0 || g.Disputed != 1 || g.Missing != 0 || g.Matched != 1 || r.ReviewRows() != 1 {
		t.Fatal(g)
	}
	for _, m := range r.ReviewScopes[0].Modules {
		if m.Module == "api_fortress" && !reflect.DeepEqual(m.DisputedRows, []int{2}) {
			t.Fatal(m)
		}
	}
	var out bytes.Buffer
	if err := renderTimeline(&out, r, "html"); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{`href="#row-2">Check review #2`, `id="row-2" tabindex="-1">`, `href="#reviews">Back to review evidence`, "Modules without supplied alerts (15)", "Showing 1 of 2", "Review differs from alert status"} {
		if !strings.Contains(out.String(), label) {
			t.Fatal("missing", label)
		}
	}
	for _, q := range []string{"review evidence", "disputed reviews", "review journal", "review_snapshot"} {
		if !strings.Contains(finderHelp(q, nil, nil), "1sec help correlator") {
			t.Fatal(q)
		}
	}
}

func TestTimelineReviewLatestDecisionAndTotals(t *testing.T) {
	aa := []map[string]any{}
	rr := []map[string]any{}
	for i, status := range []string{"OPEN", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"} {
		a := reviewFixture(i+1, reviewClock, 10+i)
		a["status"] = status
		aa = append(aa, a)
		rr = append(rr, journalFixture(i+1, status, journalClock))
	}
	bad := journalFixture(99, "FALSE_POSITIVE", journalClock)
	bad["alert_id"] = "private-label"
	rr = append(rr, bad, journalFixture(1, "RESOLVED", reviewClock), journalFixture(1, "FALSE_POSITIVE", reviewClock))
	r := readReview(t, []any{journalSource("alpha", aa, rr...)})
	x := r.ReviewScopes[0]
	if x.Open != 1 || x.Acknowledged != 1 || x.Resolved != 1 || x.FalsePositive != 1 || x.Matched != 4 || x.SharedKey != 0 || x.Disputed != 0 || r.Sources[0].Journal.InvalidIDs != 1 {
		t.Fatal(x)
	}
	out, err := json.Marshal(r)
	if err != nil || bytes.Contains(out, []byte("private-")) || !bytes.Contains(out, []byte(`"marked_false_positive":1`)) {
		t.Fatal("unexpected projected fields")
	}
}

func TestTimelineReviewEmptySource(t *testing.T) {
	r := readReview(t, []any{journalSource("alpha", nil, journalFixture(2, "OPEN", journalClock))})
	if r.Sources[0].Journal.OutsidePage != 1 || len(r.ReviewScopes) != 1 || len(r.ReviewScopes[0].NoData()) != 16 {
		t.Fatal(r)
	}
	var out bytes.Buffer
	if err := renderTimeline(&out, r, "html"); err != nil || !strings.Contains(out.String(), "No alerts supplied") || strings.Contains(out.String(), "0 of 0") {
		t.Fatal(err)
	}
}

func BenchmarkTimelineReviewEvidence(b *testing.B) {
	var sources []any
	for i := range 32 {
		var aa, rr []map[string]any
		for j, m := range allModules {
			id := i*16 + j + 1
			a := reviewFixture(id, reviewClock, j+9999)
			a["module"] = m.Name
			v := journalFixture(id, "OPEN", journalClock)
			v["module"] = m.Name
			aa = append(aa, a)
			rr = append(rr, v)
		}
		sources = append(sources, journalSource(fmt.Sprintf("node-%d", i), aa, rr...))
	}
	for _, journal := range []bool{true, false} {
		if !journal {
			for _, s := range sources {
				delete(s.(map[string]any), "review_snapshot")
			}
		}
		data, err := json.Marshal(sources)
		if err != nil {
			b.Fatal(err)
		}
		for _, format := range []string{"json", "html"} {
			b.Run(fmt.Sprintf("journal-%t/%s", journal, format), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if err := runTimeline([]string{"--format", format}, bytes.NewReader(data), io.Discard); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestTimelineReviewTypedWireFormat(t *testing.T) {
	at := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	a := core.Alert{ID: reviewID(1), Module: "api_fortress", Type: "synthetic", Severity: core.SeverityHigh, Status: core.AlertStatusFalsePositive, Timestamp: at}
	j := core.AlertReview{AlertID: a.ID, Module: a.Module, Type: a.Type, Severity: a.Severity.String(), Verdict: a.Status.String(), At: at.Add(time.Minute), ReviewerKind: "shared_key", Reviewer: "private-name", Note: "private-note"}
	s := map[string]any{"scope": "lab", "label": "node", "snapshot": map[string]any{"total": 1, "alerts": []core.Alert{a}}, "review_snapshot": map[string]any{"enabled": true, "available": true, "reviews": []core.AlertReview{j}}}
	r := readReview(t, []any{s})
	if d := r.Alerts[0].Decision; d == nil || d.State != "matched" || d.Kind != "shared_key" || r.ReviewScopes[0].FalsePositive != 1 || r.ReviewScopes[0].SharedKey != 1 {
		t.Fatal(r)
	}
	for _, f := range []string{"table", "json", "html"} {
		var out bytes.Buffer
		if err := renderTimeline(&out, r, f); err != nil || bytes.Contains(out.Bytes(), []byte("private-")) {
			t.Fatal(f, err)
		}
	}
}

func TestTimelineReviewKeepsCatalogSeparate(t *testing.T) {
	a, b, c := reviewFixture(1, reviewClock, 21), reviewFixture(2, reviewClock, 22), reviewFixture(3, reviewClock, 23)
	b["module"] = "threat_correlator"
	c["module"] = "private-name"
	r := readReview(t, []any{journalSource("alpha", []map[string]any{a, b, c}, journalFixture(1, "OPEN", journalClock))})
	scope := r.ReviewScopes[0]
	if len(scope.Modules) != 16 || len(scope.Additional) != 2 || len(scope.NoData()) != 15 || len(scope.WithAlerts()) != 3 || scope.Alerts != 3 || scope.Matched != 1 || scope.Missing != 2 {
		t.Fatal(scope)
	}
	for _, f := range []string{"table", "html", "json"} {
		var buf bytes.Buffer
		if err := renderTimeline(&buf, r, f); err != nil || strings.Contains(buf.String(), "private-name") {
			t.Fatal(f, err)
		}
		if f == "json" {
			if !strings.Contains(buf.String(), "additional_sources") {
				t.Fatal(f)
			}
		} else if !strings.Contains(buf.String(), "Internal correlator (threat_correlator)") || !strings.Contains(buf.String(), "Other sources") {
			t.Fatal(f)
		}
	}
}
