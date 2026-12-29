package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// These are fictional saved pages. No event references, client fields,
// machine addresses, services or live handlers are needed.
func gapPage(scope, label, state string, n int, module string) map[string]any {
	a := map[string]any{"id": reviewID(n), "module": module, "timestamp": reviewClock, "type": "synthetic", "severity": "HIGH", "status": "OPEN"}
	s := reviewSource(scope, label, a)
	if state != "omitted" {
		j := map[string]any{"enabled": state != "disabled", "reviews": []any{}}
		if state != "unknown" {
			j["available"] = state == "available"
		}
		s["review_snapshot"] = j
	}
	return s
}

func TestSavedReviewGapReasons(t *testing.T) {
	cases := []struct{ state, code, label string }{
		{"omitted", "page_not_supplied", "No review page supplied"},
		{"disabled", "journal_disabled", "Review journal disabled"},
		{"unavailable", "journal_unavailable", "Review journal unavailable"},
		{"unknown", "availability_unknown", "Review journal availability unknown"},
		{"available", "no_matching_record", "No matching record on the supplied review page"},
	}
	for _, m := range allModules {
		t.Run(m.Name, func(t *testing.T) {
			var pages []any
			for i, c := range cases {
				s := gapPage("studio", fmt.Sprintf("gallery-%d", i), c.state, i+1, m.Name)
				if i >= 2 {
					// A stale record on an unavailable page must not look like a match.
					n := i + 1
					if c.state == "available" {
						n = 99
					}
					v := journalFixture(n, "OPEN", journalClock)
					v["module"] = m.Name
					s["review_snapshot"].(map[string]any)["reviews"] = []any{v}
				}
				pages = append(pages, s)
			}
			r := readReview(t, pages)
			slices.Reverse(pages)
			if !reflect.DeepEqual(r, readReview(t, pages)) {
				t.Fatal("order changed the gap breakdown")
			}
			g := r.ReviewScopes[0]
			if g.Alerts != 5 || g.Missing != 5 || g.Disputed != 0 || g.Matched != 0 || len(g.Gaps) != 5 || len(g.WithAlerts()) != 1 || g.WithAlerts()[0].Module != m.Name || !slices.Equal(g.WithAlerts()[0].Gaps, g.Gaps) || r.ReviewRows() != 0 {
				t.Fatal(g)
			}
			for i, c := range cases {
				a := r.Alerts[i]
				if a.Decision != nil || string(a.ReviewGap) != c.code || a.ReviewGap.Text() != c.label || g.Gaps[i] != (timelineGapCount{a.ReviewGap, 1}) {
					t.Fatal(a, g.Gaps)
				}
			}
			for _, mode := range []string{"json", "table", "html"} {
				var b bytes.Buffer
				if err := renderTimeline(&b, r, mode); err != nil {
					t.Fatal(err)
				}
				s := b.String()
				if strings.Contains(s, "private-") || strings.Contains(s, "ZgotmplZ") {
					t.Fatal(mode)
				}
				for _, c := range cases {
					if mode == "json" {
						if strings.Count(s, `"review_gap":"`+c.code+`"`) != 1 || strings.Count(s, `"reason":"`+c.code+`","alerts":1`) != 2 {
							t.Fatal("wrong JSON counts", c)
						}
					} else if mode == "html" {
						// A sole module shares the scope breakdown. Each reason appears once
						// in that list and once more on the corresponding timeline row.
						if strings.Count(s, "<span>"+c.label+"</span>") != 1 || !strings.Contains(s, c.label+".</p>") || !strings.Contains(s, "<code>"+m.Name+"</code>") {
							t.Fatal(mode, c.label)
						}
					} else if strings.Count(s, c.label) < 3 {
						t.Fatal(mode, c.label)
					}
				}
			}
		})
	}
}

func TestSavedReviewGapOrder(t *testing.T) {
	// The earliest alert has the last reason in the display order.
	var pages []any
	for i, state := range []string{"available", "unknown", "unavailable", "disabled", "omitted", "available"} {
		for j, name := range []string{"network_guardian", "api_fortress"} {
			n := 2*i + j + 1
			pages = append(pages, gapPage("studio", fmt.Sprintf("room-%02d", n), state, n, name))
		}
	}
	r := readReview(t, pages)
	g := r.ReviewScopes[0]
	want := []timelineGapCount{{gapNoPage, 1}, {gapDisabled, 1}, {gapUnavailable, 1}, {gapUnknown, 1}, {gapNoRecord, 2}}
	if len(g.WithAlerts()) != 2 || g.Missing != 12 || r.Alerts[0].ReviewGap != gapNoRecord {
		t.Fatal(g)
	}
	for _, m := range g.WithAlerts() {
		if m.Missing != 6 || !slices.Equal(m.Gaps, want) {
			t.Fatal(m)
		}
	}
	for i := range want {
		want[i].Alerts *= 2
	}
	if !slices.Equal(g.Gaps, want) {
		t.Fatal(g.Gaps)
	}
	var out bytes.Buffer
	if err := renderTimeline(&out, r, "html"); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Modules with supplied alerts (2)", "Showing 0 of 12", "Clear Review only to see all supplied alerts."} {
		if !strings.Contains(out.String(), label) {
			t.Fatal(label)
		}
	}
}

func TestSavedReviewGapScopes(t *testing.T) {
	a := gapPage("alpha", "studio", "disabled", 1, "api_fortress")
	b := gapPage("beta", "studio", "available", 1, "api_fortress")
	c := gapPage("beta", "west", "available", 2, "api_fortress")
	d := gapPage("beta", "south", "available", 3, "api_fortress")
	e := gapPage("beta", "east", "available", 4, "api_fortress")
	d["review_snapshot"].(map[string]any)["reviews"] = []any{journalFixture(3, "FALSE_POSITIVE", journalClock)}
	e["review_snapshot"].(map[string]any)["reviews"] = []any{journalFixture(4, "OPEN", journalClock)}
	r := readReview(t, []any{e, b, d, a, c})
	if len(r.ReviewScopes) != 2 {
		t.Fatal(r.ReviewScopes)
	}
	left, right := r.ReviewScopes[0], r.ReviewScopes[1]
	if !slices.Equal(left.Gaps, []timelineGapCount{{gapDisabled, 1}}) || !slices.Equal(right.Gaps, []timelineGapCount{{gapNoRecord, 2}}) || right.Missing != 2 || right.Disputed != 1 || right.FalsePositive != 0 || right.Matched != 1 || right.Open != 1 || r.ReviewRows() != 1 {
		t.Fatal(r)
	}
	if !slices.Equal(right.WithAlerts()[0].Gaps, right.Gaps) {
		t.Fatal(right)
	}
	for _, v := range r.Alerts {
		if (v.Decision == nil) != (v.ReviewGap != "") {
			t.Fatal(v)
		}
	}
	for _, mode := range []string{"html", "table", "json"} {
		var out bytes.Buffer
		if err := renderTimeline(&out, r, mode); err != nil {
			t.Fatal(err)
		}
		if mode == "json" {
			var result timelineReport
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || !reflect.DeepEqual(result.ReviewScopes, r.ReviewScopes) {
				t.Fatal("JSON review totals", err)
			}
		}
		if mode == "json" && strings.Count(out.String(), `"review_gap":`) != 3 {
			t.Fatal(out.String())
		}
		if mode != "json" && !strings.Contains(out.String(), "Matched decisions") {
			t.Fatal("status counts must identify their denominator", mode)
		}
		if mode == "html" && (strings.Count(out.String(), `>Check review #`) != 1 || strings.Contains(out.String(), "Clear Review only")) {
			t.Fatal("unexpected dispute link")
		}
	}
}

func TestSavedReviewGapOmission(t *testing.T) {
	plain := gapPage("demo", "studio", "omitted", 1, "api_fortress")
	matched := gapPage("demo", "studio", "available", 1, "api_fortress")
	matched["review_snapshot"].(map[string]any)["reviews"] = []any{journalFixture(1, "OPEN", journalClock)}
	for _, doc := range []any{[]any{plain}, []any{matched}, []any{journalSource("gallery", nil)}} {
		r := readReview(t, doc)
		for _, mode := range []string{"json", "table", "html"} {
			var out bytes.Buffer
			if err := renderTimeline(&out, r, mode); err != nil {
				t.Fatal(err)
			}
			for _, v := range []string{`"review_gap`, "Reasons for missing review evidence", "No matching record on the supplied review page", "No review page supplied"} {
				if strings.Contains(out.String(), v) {
					t.Fatal("invented a gap", mode, v)
				}
			}
		}
	}
}

func TestSavedReviewGapAdditional(t *testing.T) {
	r := readReview(t, []any{gapPage("room", "west", "available", 1, "private-module"), gapPage("room", "east", "disabled", 2, "threat_correlator")})
	g := r.ReviewScopes[0]
	if len(g.Modules) != 16 || len(g.NoData()) != 16 || len(g.Additional) != 2 || g.Missing != 2 {
		t.Fatal(g)
	}
	var out bytes.Buffer
	if err := renderTimeline(&out, r, "html"); err != nil || !strings.Contains(out.String(), "Alert breakdown by group (2)") || strings.Contains(out.String(), "Modules with supplied alerts") {
		t.Fatal("additional groups must not inflate module counts", err)
	}
	want := map[string]reviewGapReason{"other": gapNoRecord, "threat_correlator": gapDisabled}
	for _, m := range g.Additional {
		if !slices.Equal(m.Gaps, []timelineGapCount{{want[m.Module], 1}}) {
			t.Fatal(m)
		}
	}
}

func TestSavedReviewGapHelp(t *testing.T) {
	for _, q := range []string{"review gaps", "missing review evidence"} {
		if !strings.Contains(finderHelp(q, nil, nil), "1sec help correlator") {
			t.Fatal(q)
		}
	}
	var out strings.Builder
	plain := func(s string) string { return s }
	if !renderCommandHelp("correlator", func(f string, v ...any) (int, error) { return fmt.Fprintf(&out, f, v...) }, plain, plain) || !strings.Contains(out.String(), "Review gaps explain missing evidence by scope, module and alert.") {
		t.Fatal("missing help")
	}
}
