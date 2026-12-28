package main

import (
	"bytes"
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
	for _, token := range []string{"1 expected engine had two snapshots in time order.", "Snapshot within limit", "<b>1</b> module with gaps · <b>1</b> overdue input", "View details", "→ now overdue", "Changes only", "Previous <time>", "Current <time>"} {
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
