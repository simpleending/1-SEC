package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSavedReportPresentation(t *testing.T) {
	var coverage, timeline bytes.Buffer
	body := inputPair(`"east","west"`, inputEntry("east", inputTestClock, inputTestClock, "api_fortress"), inputEntry("east", nextStamp, inputTestClock, "api_fortress"))
	r, err := readInputReport(strings.NewReader(body), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err = writeInputReport(&coverage, r, "html"); err != nil {
		t.Fatal(err)
	}
	alerts := readReview(t, []any{reviewSource("demo", "east", reviewFixture(1, reviewClock, 100))})
	if err = renderTimeline(&timeline, alerts, "html"); err != nil {
		t.Fatal(err)
	}
	for _, report := range []string{coverage.String(), timeline.String()} {
		for _, token := range []string{`<h1>`, `class="skip"`, `class="brand"`, `class="fold"`, `class="numbers"`, `name="description"`, `default-src 'none'`, `prefers-reduced-motion`} {
			if strings.Count(report, token) != 1 {
				t.Errorf("expected one %q", token)
			}
		}
		if strings.Contains(report, "outline:3px") || !strings.Contains(report, ":focus-visible code{text-decoration:underline") || !strings.Contains(report, "input:focus-visible+label") {
			t.Error("saved reports need a visible keyboard cue without a focus ring")
		}
		if !strings.Contains(report, "@media print") {
			t.Fatal("missing print rules")
		}
		for _, token := range []string{"<script", "https:", "http:", "@import", "private-", "sensitive-", "↗"} {
			if strings.Contains(report, token) {
				t.Errorf("unexpected %q", token)
			}
		}
	}
	h := coverage.String()
	if strings.Count(h, ` title="`) != 2*len(allModules) {
		t.Fatal("map cardinality")
	}
	for _, token := range []string{"1 expected engine had two snapshots in time order.", "Engine snapshot within limit", "<b>1</b> module with gaps · <b>1</b> overdue module input", "View details", "→ now overdue", "Changes only", "Previous <time>", "Current <time>"} {
		if !strings.Contains(h, token) {
			t.Error(token)
		}
	}
}

func TestInputReportNoTimingAssumption(t *testing.T) {
	r, err := readInputReport(strings.NewReader(sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock))), nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writeInputReport(&b, r, "html"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Overdue receipts") || !strings.Contains(b.String(), "<b>15</b>Unmeasured rows") {
		t.Fatal("timing shown without limits")
	}
	for _, m := range r.Engines[0].Modules {
		want := "none"
		if m.Module == "api_fortress" {
			want = "check"
		}
		if m.Mark() != want {
			t.Fatal(m)
		}
	}
}

func TestSavedReportPrintedScope(t *testing.T) {
	reports := []struct {
		name, raw string
		windows   inputWindows
		engines   int
	}{
		{"missing", `{"expected":["east","west"],"snapshots":[]}`, nil, 2},
		{"single", sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock)), nil, 1},
		{"full", fullInputPair(maxInputEngines), inputWindows{"api_fortress": time.Minute}, maxInputEngines},
	}
	for _, tc := range reports {
		t.Run(tc.name, func(t *testing.T) {
			r, err := readInputReport(strings.NewReader(tc.raw), tc.windows)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err = writeInputReport(&out, r, "html"); err != nil {
				t.Fatal(err)
			}
			h := out.String()
			if strings.Contains(h, "@media(max-width:") || !strings.Contains(h, "@media screen and (max-width:58rem)") {
				t.Fatal("phone rule changes print tables")
			}
			if strings.Count(h, `class="print-key"`) != tc.engines || strings.Count(h, `<colgroup><col><col><col><col><col><col></colgroup>`) != tc.engines || strings.Count(h, `scope="row"`) != tc.engines*len(allModules) {
				t.Fatal("incomplete printed catalog or column widths")
			}
			for i, s := range r.Engines {
				for _, part := range []string{
					fmt.Sprintf(`id="jump-%d"`, i), fmt.Sprintf(`href="#jump-%d"`, i),
					fmt.Sprintf(`aria-label="Back to engines, %s"`, s.Label),
					fmt.Sprintf(`<th colspan="6">%s · %s</th>`, s.Label, s.Snapshot),
				} {
					if strings.Count(h, part) != 1 {
						t.Errorf("expected one %q", part)
					}
				}
			}
			for _, needle := range []string{"display:table-header-group", "details:not([open])", "Only open guidance is printed", "break-before:page", "counter(pages)"} {
				if !strings.Contains(h, needle) {
					t.Errorf("missing %s", needle)
				}
			}
		})
	}
}

func TestSavedReportPrintFiltersPreserveRows(t *testing.T) {
	r := readReview(t, []any{reviewSource("demo", "east", reviewFixture(1, reviewClock, 100))})
	var b bytes.Buffer
	if err := renderTimeline(&b, r, "html"); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, v := range []string{`@media screen and (max-width:46rem)`, `#focus:checked~article.routine`, `#focus:not(:checked)~#focus-help{display:none}`, `.review-count:before{content:"Review only.`, `counter(pages)`, reviewID(1)} {
		if !strings.Contains(s, v) {
			t.Errorf("missing %s", v)
		}
	}
}
