package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func reviewID(i int) string { return fmt.Sprintf("12345678-1234-4000-8000-%012d", i) }
func reviewFixture(i int, stamp string, event int) map[string]any {
	return map[string]any{"id": reviewID(i), "timestamp": stamp, "module": "api_fortress", "severity": "HIGH", "type": "synthetic", "status": "OPEN", "event_ids": []string{reviewID(event)}, "description": "sensitive-field", "metadata": map[string]any{"source_ip": "private-field", "principal": "sensitive-field"}}
}
func reviewPage(records ...map[string]any) map[string]any {
	if records == nil {
		records = []map[string]any{}
	}
	return map[string]any{"total": len(records), "alerts": records}
}
func reviewSource(scope, label string, records ...map[string]any) map[string]any {
	return map[string]any{"scope": scope, "label": label, "snapshot": reviewPage(records...)}
}
func readReview(t *testing.T, v any) timelineReport {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	r, err := readTimeline(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const reviewClock = "2026-12-29T20:00:00Z"

func TestTimelineSharedReferences(t *testing.T) {
	a := reviewFixture(1, reviewClock, 100)
	b := reviewFixture(2, "2026-12-29T21:02:00+01:00", 101)
	b["metadata"].(map[string]any)["parent_event_id"] = reviewID(100)
	c := reviewFixture(3, "2026-12-29T20:03:00Z", 100)
	d := reviewFixture(4, "2026-12-29T20:04:00Z", 103)
	e := reviewFixture(5, "2026-12-29T20:15:00.000000001Z", 100)
	east := reviewSource("sample", "east", a, d)
	west := reviewSource("sample", "west", e, b)
	other := reviewSource("another", "north", c)
	r := readReview(t, []any{west, east, other})
	if r.CrossEngine != 1 || len(r.Groups) != 1 || len(r.Alerts) != 5 || len(r.Sources) != 3 {
		t.Fatal(r)
	}
	g := r.Groups[0]
	if g.Reference != reviewID(100) || g.EngineCount != 2 || len(g.Members) != 2 || g.Members[0].Row != 1 || g.Members[1].Row != 2 || g.Members[1].Role != "parent" {
		t.Fatal(g)
	}
	if r.Alerts[1].At != "2026-12-29T20:02:00Z" || r.Alerts[0].Engine != "east" {
		t.Fatal(r.Alerts)
	}
	if !reflect.DeepEqual(r, readReview(t, []any{other, reviewSource("sample", "east", d, a), reviewSource("sample", "west", b, e)})) {
		t.Fatal("input order changed timeline")
	}
	for _, format := range []string{"json", "html", "table"} {
		var out bytes.Buffer
		if err := renderTimeline(&out, r, format); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		if !strings.Contains(s, reviewID(1)) || !strings.Contains(s, reviewID(100)) || strings.Contains(s, "private-field") || strings.Contains(s, "sensitive-field") || strings.Contains(s, "<script") {
			t.Fatal(format)
		}
	}
}

func TestTimelineOutcomesAndLocalReferences(t *testing.T) {
	a := reviewFixture(1, reviewClock, 100)
	b := reviewFixture(2, "2026-12-29T20:15:00Z", 101)
	b["type"] = "flagged_request_allowed"
	b["observation_only"] = true
	b["metadata"] = map[string]any{"flagged_event_id": reviewID(100), "outcome": "allowed_anyway", "outcome_evidence": "reported by the application"}
	c := reviewFixture(3, "2026-12-29T20:16:00Z", 102)
	c["observation_only"] = true
	c["module"] = "threat_correlator"
	c["type"] = "distributed_finding"
	c["metadata"] = map[string]any{"related_alert_ids": []string{reviewID(1), reviewID(4)}}
	d := reviewFixture(4, "2026-12-29T20:17:00Z", 103)
	r := readReview(t, []any{reviewSource("org", "server", a, b, c), reviewSource("org", "elsewhere", d)})
	if r.Alerts[1].Outcome != "reported_allowed" || len(r.Groups) != 1 || r.CrossEngine != 0 || r.Unresolved != 1 {
		t.Fatal(r)
	}
	if refs := r.Alerts[2].Related; len(refs) != 2 || refs[0].Row != 1 || refs[1].Row != 0 {
		t.Fatal(refs)
	}
	b["metadata"].(map[string]any)["outcome"] = "blocked"
	if got := readReview(t, reviewPage(b)).Alerts[0].Outcome; got != "unverified" {
		t.Fatal(got)
	}
}

func TestTimelineOfflineFile(t *testing.T) {
	raw, _ := json.Marshal(reviewPage(reviewFixture(1, reviewClock, 100)))
	path := filepath.Join(t.TempDir(), "review.html")
	var out bytes.Buffer
	if err := runTimeline([]string{"--format", "html", "--output", path}, bytes.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(orig, []byte("Alert timeline")) || out.Len() != 0 {
		t.Fatal(err)
	}
	if runTimeline([]string{"--output", path}, bytes.NewReader(raw), &out) == nil {
		t.Fatal("prior report replaced")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(orig, after) {
		t.Fatal("changed prior bytes")
	}
	for _, args := range [][]string{{"--profile", "demo"}, {"--host", "demo"}, {"--format", "bad"}, {"--api-key", "demo"}, {"unexpected"}} {
		if runTimeline(args, bytes.NewReader(raw), &out) == nil {
			t.Fatal("accepted incompatible options")
		}
	}
	if err := runTimeline([]string{"--json"}, bytes.NewReader(raw), &out); err != nil || !json.Valid(out.Bytes()) {
		t.Fatal(err, out.String())
	}
}

func TestTimelineRejectsInvalidPages(t *testing.T) {
	base := reviewFixture(1, reviewClock, 10)
	reject := func(v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readTimeline(bytes.NewReader(b)); err == nil {
			t.Fatalf("accepted %d byte invalid document", len(b))
		}
	}
	for _, raw := range []string{
		"", " ", "null", "[]", "{}", "false", "[] []", string([]byte{0xff}),
		`{"alerts":[],"total":0,"Total":0}`, `{"alerts":[],"total":0,"not_shown":null}`,
		`{"alerts":[],"total":0,"not_shown":-1}`, `{"alerts":[],"total":0,"ungrouped_total":0}`,
		`{"alerts":[],"total":1}`, `{"alerts":[],"total":null}`,
		`{"alerts":null,"total":0}`, `[{"scope":"demo","label":"demo","snapshot":{"alerts":[],"total":0},"extra":1}]`,
		strings.Repeat(" ", timelineBytes) + `{"alerts":[],"total":0}`,
	} {
		var out bytes.Buffer
		if runTimeline(nil, strings.NewReader(raw), &out) == nil || out.Len() != 0 {
			t.Fatalf("accepted or wrote partial output for %d bytes", len(raw))
		}
	}
	reject(reviewPage(base, base))
	reject([]any{reviewSource("lab", "a", base), reviewSource("lab", "b", base)})
	reject([]any{reviewSource("lab", "EAST"), reviewSource("lab", "east")})
	reject([]any{reviewSource("lab", "<html>")})
	reject([]any{reviewSource("unknown", "east")})
	reject([]any{reviewSource("", "east")})
	for key, val := range map[string]any{"repeats": 1, "timestamp": "invalid", "id": "00000000-0000-0000-0000-000000000000", "event_ids": make([]string, 65), "module": "", "metadata": map[string]any{"tenant_id": "foreign"}} {
		v := reviewFixture(1, reviewClock, 10)
		v[key] = val
		reject(reviewPage(v))
	}
	var sources []any
	for i := 0; i <= maxInputEngines; i++ {
		sources = append(sources, reviewSource("org", fmt.Sprintf("server-%d", i)))
	}
	reject(sources)
	reject(map[string]any{"alerts": make([]int, timelineMaxAlerts+1), "total": timelineMaxAlerts + 1})
	var many []map[string]any
	for i := 0; i <= timelineMaxRefs/64; i++ {
		v := reviewFixture(i, reviewClock, 1)
		v["event_ids"] = make([]string, 64)
		many = append(many, v)
	}
	reject(reviewPage(many...))
	r := readReview(t, []any{reviewSource("red", "a", base), reviewSource("blue", "a", base)})
	if r.CrossEngine != 0 || len(r.Groups) != 0 || len(r.Alerts) != 2 {
		t.Fatal(r)
	}
}

func TestTimelineAdvisoryEvidence(t *testing.T) {
	a := reviewFixture(1, reviewClock, 10)
	b := reviewFixture(2, reviewClock, 11)
	b["module"] = "threat_correlator"
	b["type"] = "distributed_finding"
	b["observation_only"] = true
	b["metadata"] = map[string]any{"source_count": 4, "related_alert_ids": []string{reviewID(1), reviewID(1), reviewID(2), "bad", reviewID(9)}}
	page := reviewPage(b, a)
	page["not_shown"] = 7
	r := readReview(t, page)
	if r.Sources[0].NotShown != 7 || r.Unresolved != 4 || r.ReviewRows() != 2 || !reflect.DeepEqual(r.Alerts[0].ReferencedBy, []int{2}) || len(r.Alerts[1].Related) != 2 {
		t.Fatal(r)
	}
	for _, format := range []string{"html", "table"} {
		var buf bytes.Buffer
		if err := renderTimeline(&buf, r, format); err != nil || !strings.Contains(buf.String(), "Reported addresses: 4. Local alert IDs found: 1 of 2 supplied.") || !strings.Contains(buf.String(), "Referenced by #2") || !strings.Contains(buf.String(), "7 explicitly omitted") {
			t.Fatal(format, err)
		}
	}
	for _, n := range []any{1, nil, -1, "four", 0, 2.5} {
		b["metadata"] = map[string]any{"source_count": n}
		r := readReview(t, reviewPage(b))
		if r.ReviewRows() != 1 || r.Alerts[0].Addresses != nil || !strings.Contains(r.Alerts[0].AdvisorySummary(), "unknown") {
			t.Fatal(n)
		}
	}
	b["observation_only"] = false
	if r := readReview(t, reviewPage(b)); r.ReviewRows() != 0 || r.Alerts[0].Advisory {
		t.Fatal(r)
	}
}

func TestTimelineApplicationConflictsAndIndependentIDs(t *testing.T) {
	a, b := reviewFixture(1, reviewClock, 1), reviewFixture(2, reviewClock, 2)
	for _, v := range []map[string]any{a, b} {
		v["observation_only"] = true
		v["type"] = "enforcement_outcome_conflict"
		v["metadata"] = map[string]any{"flagged_event_id": "ext-" + reviewID(40), "outcome": "contradictory", "outcome_evidence": "reported by the application"}
	}
	c := reviewFixture(3, reviewClock, 40)
	r := readReview(t, reviewPage(c, b, a))
	if r.Unresolved != 2 || len(r.Groups) != 0 || r.Alerts[0].Outcome != "reported_conflict" {
		t.Fatal(r)
	}
	c["event_ids"] = []string{"ext-" + reviewID(40), "ext-" + reviewID(40), "sensor-" + reviewID(40)}
	r = readReview(t, reviewPage(c, b, a))
	if r.Unresolved != 0 || len(r.Groups) != 1 || len(r.Groups[0].Members) != 3 || r.Groups[0].Members[0].Role != "flagged" || r.Groups[0].Members[2].Role != "trigger" {
		t.Fatal(r)
	}
	a["observation_only"] = false
	b["metadata"].(map[string]any)["outcome_evidence"] = "other"
	c["severity"], c["status"], c["module"] = "bad", "bad", "private-name"
	r = readReview(t, reviewPage(a, b, c))
	if len(r.Groups) != 0 || r.Alerts[0].Outcome != "unverified" || r.Alerts[1].Outcome != "unverified" || r.Alerts[2].Module != "other" || r.Alerts[2].Severity != "UNKNOWN" || r.Alerts[2].Status != "UNKNOWN" {
		t.Fatal(r)
	}
}

func TestTimelineEmptyAndNoShared(t *testing.T) {
	r := readReview(t, reviewPage())
	for _, format := range []string{"html", "table", "json"} {
		var b bytes.Buffer
		if err := renderTimeline(&b, r, format); err != nil {
			t.Fatal(err)
		}
		if format == "json" && (!strings.Contains(b.String(), `"alerts":[]`) || !strings.Contains(b.String(), `"groups":[]`)) {
			t.Fatal(b.String())
		}
		if format == "html" && (!strings.Contains(b.String(), "No alerts were supplied") || strings.Contains(b.String(), `id="focus"`)) {
			t.Fatal("empty report suggests rows exist")
		}
	}
}

func TestCorrelationReportOptionalCounters(t *testing.T) {
	for _, compact := range []bool{false, true} {
		var out bytes.Buffer
		renderCorrelationReport(&out, []byte(`{"status":"running","active_sources":0,"distributed_advisories":4,"source_queue_depth":0,"source_queue_drops":null,"source_expired_on_arrival":"bad"}`), compact)
		if !strings.Contains(out.String(), "advisories since startup  4") || !strings.Contains(out.String(), "0 pending | unknown dropped | unknown expired") || strings.Contains(out.String(), "correlator timeline") == compact {
			t.Fatal(out.String())
		}
		out.Reset()
		renderCorrelationReport(&out, []byte(`{"status":"running","active_sources":0}`), compact)
		if strings.Contains(out.String(), "IP queue") || strings.Contains(out.String(), "advisories since startup") {
			t.Fatal(out.String())
		}
	}
	for _, s := range []string{"-1", "1.1", "18446744073709551616", "null", `"0"`} {
		if correlationCount([]byte(s)) != "unknown" {
			t.Fatal(s)
		}
	}
}

func TestTimelineDiscovery(t *testing.T) {
	for _, q := range []string{"timeline", "shared_events", "Alert Timeline", "distributed advisories", "incident timeline"} {
		out := finderHelp(q, nil, nil)
		if !strings.Contains(out, "1sec help correlator") || !strings.Contains(out, "1sec correlator\n  timeline") {
			t.Fatal(q, out)
		}
	}
	var b bytes.Buffer
	renderCommandHelp("correlator", func(format string, args ...any) (int, error) { return fmt.Fprintf(&b, format, args...) }, func(v string) string { return v }, func(v string) string { return v })
	for _, want := range []string{"TIMELINE (OFFLINE)", "--format table|json|html", "--output new-file", "ungrouped 1sec alerts --json", "< alerts.json", "15 minutes", "history show", "expiry marker"} {
		if !strings.Contains(b.String(), want) {
			t.Fatal(want)
		}
	}
}

func BenchmarkTimeline(b *testing.B) {
	for _, count := range []int{1, 32} {
		var fleet []any
		for i := range count {
			var alerts []map[string]any
			for j := range 16 {
				alerts = append(alerts, reviewFixture(i*16+j, reviewClock, 1000+j/2))
			}
			fleet = append(fleet, reviewSource("lab", fmt.Sprintf("node-%02d", i), alerts...))
		}
		raw, err := json.Marshal(fleet)
		if err != nil {
			b.Fatal(err)
		}
		for _, format := range []string{"json", "html"} {
			b.Run(fmt.Sprintf("%d-alerts/%s", count*16, format), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				args := []string{"--format", format}
				for b.Loop() {
					if err := runTimeline(args, bytes.NewReader(raw), io.Discard); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestTimelineBoundedArraysAndActualAlertExport(t *testing.T) {
	a := reviewFixture(1, reviewClock, 99)
	var page bytes.Buffer
	rows := []interface{}{a}
	renderAlertReport(&page, FormatJSON, map[string]interface{}{"alerts": rows, "total": len(rows)}, rows)
	r, err := readTimeline(bytes.NewReader(page.Bytes()))
	if err != nil || len(r.Alerts) != 1 || r.Alerts[0].ID != reviewID(1) {
		t.Fatal(err, r)
	}
	for _, blob := range []string{
		`{"alerts":[0,0],"total":0}`,
		`{"alerts":[` + strings.Repeat("0,", 50000) + `0],"total":1}`,
		`{"alerts":[{"event_ids":[` + strings.Repeat(`"",`, 50000) + `""]}],"total":1}`,
		`{"alerts":[],"total":9223372036854775807}`,
	} {
		if _, err := readTimeline(strings.NewReader(blob)); err == nil {
			t.Fatalf("accepted incorrect list size for %d bytes", len(blob))
		}
	}
	var ids timelineIDs
	if err := json.Unmarshal([]byte("["+strings.Repeat(" ", 8192)+`"`+reviewID(42)+`"]`), &ids); err != nil || len(ids) != 1 || ids[0] != reviewID(42) {
		t.Fatal(ids, err)
	}
	if err := json.Unmarshal([]byte("["+strings.Repeat(`"",`, 50000)+`""]`), &ids); err == nil || len(ids) > 128 {
		t.Fatal("oversized ID list")
	}
}

func TestCorrelationReportNoRepeatedCounters(t *testing.T) {
	var buf bytes.Buffer
	renderCorrelationReport(&buf, []byte(`{"status":"running","source_queue_depth":5,"distributed_advisories":8,"source_queue_drops":7,"source_expired_on_arrival":6,"activity":{"retained":0,"total_groups":0,"missing_scope":0,"evicted":0,"unlinked_alerts":0,"duplicate_ids":0,"groups":[]}}`), true)
	for _, word := range []string{"5 pending", "advisories since startup  8", "7 IP queue drops", "6 since startup"} {
		if strings.Count(buf.String(), word) != 1 {
			t.Fatal(word, buf.String())
		}
	}
	if strings.Contains(buf.String(), "7 dropped") || strings.Contains(buf.String(), "6 expired") {
		t.Fatal(buf.String())
	}
}

func TestTimelineAtBounds(t *testing.T) {
	const shared = 80000
	rows := make([]map[string]any, timelineMaxAlerts)
	for i := range rows {
		row := reviewFixture(i+1, reviewClock, shared)
		row["event_ids"] = []string{reviewID(shared), reviewID(shared + 1), reviewID(shared + 2), reviewID(shared + 3)}
		rows[i] = row
	}
	r := readReview(t, reviewPage(rows...))
	if len(r.Alerts) != timelineMaxAlerts || r.CrossEngine != 0 || len(r.Groups) != 4 || len(r.Groups[3].Members) != timelineMaxAlerts || r.Unresolved != 0 {
		t.Fatal("complete page lost references")
	}
	var records []any
	for i := 0; i < maxInputEngines; i++ {
		records = append(records, reviewSource("lab", fmt.Sprintf("engine-%d", i), rows[i]))
	}
	r = readReview(t, records)
	if r.CrossEngine != 4 || len(r.Sources) != maxInputEngines || r.Groups[0].EngineCount != maxInputEngines {
		t.Fatal("lost an engine")
	}
}
