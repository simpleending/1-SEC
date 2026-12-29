package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestHigherFilter(t *testing.T) {
	// Fictional observations. The candidate is higher in all three timings
	// and unchanged in both allocation metrics. None of those rows are mixed.
	a, b := mustRead(t, example(t, 100)), mustRead(t, example(t, 200))
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	var page, table bytes.Buffer
	if err = c.write(&page, "html"); err != nil {
		t.Fatal(err)
	}
	if err = c.write(&table, "table"); err != nil {
		t.Fatal(err)
	}
	h := page.String()
	if strings.Contains(h, `id="review"`) || !strings.Contains(h, `id="higher"`) || !strings.Contains(h, `aria-describedby="higher-note"`) {
		t.Error("expected a higher filter even with no mixed or clock-limited profiles")
	}
	if got := strings.Count(h, ` data-higher>`); got != 96 {
		t.Errorf("got %d higher cells, want 96", got)
	}
	if strings.Count(h, "No higher ranges for this metric.") != 2 {
		t.Error("zero-match feedback missing for allocations")
	}
	if !strings.Contains(table.String(), "Higher ranges without a lower metric") || strings.Count(table.String(), "Higher  p50_ns, p95_ns, p99_ns") != 32 {
		t.Error("text list omitted higher-only profiles")
	}
}

func TestHigherFilterTradeoffs(t *testing.T) {
	a, b := mustRead(t, example(t, 100)), mustRead(t, example(t, 200))
	for i := range rounds {
		k := slot{series{"api_fortress", "repeat"}, i}
		v := b.trials[k]
		v.MedianNS = 30
		b.trials[k] = v
		k = slot{series{"supply_chain", "spread"}, i}
		v = b.trials[k]
		if i == 0 {
			v.ClockNS = v.P95NS
		}
		b.trials[k] = v
	}
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	var page, table bytes.Buffer
	if err = c.write(&page, "html"); err != nil {
		t.Fatal(err)
	}
	if err = c.write(&table, "table"); err != nil {
		t.Fatal(err)
	}
	for _, cue := range []string{`Mixed or clock-limited (2 of 32)`, `id="higher"`, `#higher:checked~#review:checked`, `30 higher ranges hidden`, `1 clock-limited profile excluded`, `role="status"`} {
		if !strings.Contains(page.String(), cue) {
			t.Errorf("missing %s", cue)
		}
	}
	text := table.String()
	if strings.Count(text, "api_fortress/repeat") != 1 || !strings.Contains(text, "supply_chain/spread\n  Higher  p99_ns\n") {
		t.Error("mixed profile duplicated or clock-limited timing counted")
	}
}
