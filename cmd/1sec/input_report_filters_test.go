package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func filterExample(t *testing.T, raw string) string {
	t.Helper()
	r, err := readInputReport(strings.NewReader(raw), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = writeInputReport(&out, r, "html"); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestCoverageFilterFeedback(t *testing.T) {
	page := filterExample(t, fullInputPair(maxInputEngines))
	for _, token := range []string{
		`role="status" aria-atomic="true"`, `<button type="reset">Clear filters</button>`,
		`<b>32 of 512 rows</b> across 32 of 32 engines`,
		`href="#engine-0">First match</a>`, `href="#modules">Edit filters</a>`,
		`form-action 'none'`, `#changes:checked~#gaps:checked~:is(section,.selection) .both-count`,
	} {
		if !strings.Contains(page, token) {
			t.Errorf("missing %s", token)
		}
	}
	beforeGuide, _, exists := strings.Cut(page, `<details class="filter-guide">`)
	if !exists {
		t.Fatal("missing filter guide")
	}
	for _, id := range []string{"review-help", "changes-help", "gaps-help"} {
		if !strings.Contains(beforeGuide, `aria-describedby="`+id+`"`) || !strings.Contains(beforeGuide, `id="`+id+`" hidden`) {
			t.Errorf("%s must be available even when the guide is closed", id)
		}
	}
	if strings.Count(page, `form="filters"`) != 3 || strings.Count(page, `<form `) != 1 ||
		strings.Contains(page, "<script") || strings.Contains(page, `type="submit"`) || strings.Contains(page, ` action=`) {
		t.Error("only a local reset should be available")
	}
}

func TestCoverageFilterTargets(t *testing.T) {
	// Provide rows in report order. Only the last two engines have
	// changes and only the last one has a change with a recorded gap.
	changed, two := 1, 2
	gap := uint64(1)
	r := inputReport{
		Comparison: &fleetComparison{Compared: 2},
		Engines: []engineInputs{
			{Modules: []inputRow{{}, {}}},
			{Modules: []inputRow{{Advice: "review", Gaps: &gap}, {}}, WithGaps: 1},
			{Modules: []inputRow{{Previous: &priorInput{}}, {}}, Comparison: &engineComparison{Changed: &changed}},
			{Modules: []inputRow{{Previous: &priorInput{}}, {Previous: &priorInput{}, Gaps: &gap}}, WithGaps: 1, Comparison: &engineComparison{Changed: &two}},
		},
	}
	f := r.FilterSummary()
	for _, tc := range []struct {
		name                 string
		got                  inputMatches
		rows, engines, first int
	}{
		{"all", f.All, 8, 4, 0},
		{"review", f.Review, 4, 3, 1},
		{"gaps", f.Gaps, 2, 2, 1},
		{"changes", f.Changes, 3, 2, 2},
		{"combined", f.Both, 1, 1, 3},
	} {
		want := inputMatches{Rows: tc.rows, Engines: tc.engines, First: tc.first, TotalRows: 8, TotalEngines: 4}
		if tc.got != want {
			t.Errorf("%s: got %+v, want %+v", tc.name, tc.got, want)
		}
	}
}

func TestCoverageFilterNoPairs(t *testing.T) {
	page := filterExample(t, inputPair(`"east","west"`, "", ""))
	for _, token := range []string{"No ordered snapshot pairs to compare.", "No sampled rows to check for gaps.", `<b>32 of 32 rows</b> across 2 of 2 engines`} {
		if !strings.Contains(page, token) {
			t.Error(token)
		}
	}
	if strings.Count(page, ">First match</a>") != 1 {
		t.Error("only Review can match these unmeasured rows")
	}
	single := filterExample(t, sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock)))
	if strings.Contains(single, `id="changes"`) || strings.Count(single, `form="filters"`) != 2 || !strings.Contains(single, "across 1 of 1 engine ") {
		t.Error("single engine should have only review and gap filters")
	}
}
