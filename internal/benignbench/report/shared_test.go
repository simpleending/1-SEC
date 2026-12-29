package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// The same first two inputs occur in both profiles. Counting these in
// each profile, or counting both files, would inflate the reported totals.
func withSharedOutcomes(r *run) {
	for _, name := range []string{"data_poisoning", "deepfake_shield"} {
		for _, profile := range []string{"spread", "repeat"} {
			key := series{name, profile}
			for i := range rounds {
				k := slot{key, i}
				m := r.trials[k]
				m.RecordStates = "FF" + m.RecordStates[2:]
				if name == "data_poisoning" && profile == "repeat" {
					m.RecordStates = m.RecordStates[:shared] + "..." + m.RecordStates[shared+3:]
				}
				m.Flagged = strings.Count(m.RecordStates, "F")
				m.Alerts = m.Flagged
				m.Types = map[string]int{"LOW/private-marker": m.Flagged}
				r.trials[k] = m
			}
			c := r.cases[key]
			if name == "deepfake_shield" {
				c.UnscoredFlags = 2
			} else {
				c.UnexpectedFlags = 2
				if profile == "repeat" {
					c.WarningMissing = 3
				}
			}
			r.cases[key] = c
		}
		key := series{name, "distinct"}
		c := r.cases[key]
		if name == "deepfake_shield" {
			c.UnscoredFlags = 2
		} else {
			c.UnexpectedFlags = 2
			c.WarningMissing = 3
		}
		r.cases[key] = c
	}
}

func TestSharedOutcomes(t *testing.T) {
	a, b := mustRead(t, example(t, 100)), mustRead(t, example(t, 80))
	withSharedOutcomes(a)
	withSharedOutcomes(b)
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	want := []sharedOutcome{
		{"data_poisoning", "Unexpected flags", "quiet cases", 2, 1024},
		{"data_poisoning", "Missed warnings", "expected warnings", 3, 992},
		{"deepfake_shield", "Unscored flags", "unscored cases", 2, 480},
	}
	if !slices.Equal(c.shared, want) {
		t.Fatal(c.shared)
	}
	for _, format := range []string{"html", "table", "json", "csv"} {
		var out bytes.Buffer
		if err = c.write(&out, format); err != nil {
			t.Fatal(err)
		}
		v := out.String()
		for _, hidden := range []string{"private example", "private-marker", "RecordStates"} {
			if strings.Contains(v, hidden) {
				t.Fatal(format, hidden)
			}
		}
		if format == "json" || format == "csv" {
			without := c
			without.shared = nil
			var original bytes.Buffer
			if err = without.write(&original, format); err != nil || !bytes.Equal(original.Bytes(), out.Bytes()) {
				t.Fatal(format, "changed machine-readable output")
			}
			continue
		}
		if strings.Count(v, "Outcomes in both runs") != 1 {
			t.Fatal(format, "missing shared outcomes")
		}
		if format == "html" {
			for _, part := range []string{"href=\"#outcomes\"", "id=\"outcomes\" tabindex=\"-1\"", "<strong>2</strong> <span>of 1,024 quiet cases", "<strong>3</strong> <span>of 992 expected warnings", "<strong>2</strong> <span>of 480 unscored cases"} {
				if strings.Count(v, part) != 1 {
					t.Error("missing or duplicated", part)
				}
			}
		} else {
			for _, part := range []string{"Unscored 4512 (2 flagged)", "2 of 1024 quiet cases", "3 of 992 expected warnings", "2 of 480 unscored cases"} {
				if strings.Count(v, part) != 1 {
					t.Error("missing or duplicated", part)
				}
			}
		}
	}
}

func TestSharedOutcomeVisibility(t *testing.T) {
	for _, m := range []moduleResult{
		{Module: "quiet", counts: counts{Quiet: 12}},
		{Module: "unscored", counts: counts{Unscored: 23, UnscoredFlags: 7}},
		{Module: "missed", counts: counts{WarningExpected: 9, WarningMissing: 1}},
		{Module: "unexpected", counts: counts{Quiet: 12, UnexpectedFlags: 2}},
	} {
		c := comparison{Totals: m.counts, shared: sharedOutcomes([]moduleResult{m})}
		visible := m.Module != "quiet"
		for _, f := range []string{"table", "html"} {
			var out bytes.Buffer
			if err := c.write(&out, f); err != nil {
				t.Fatal(err)
			}
			v := out.String()
			if strings.Contains(v, "Outcomes in both runs") != visible || (f == "html" && strings.Contains(v, "href=\"#outcomes\"") != visible) {
				t.Error(f, m.Module)
			}
		}
	}
}
