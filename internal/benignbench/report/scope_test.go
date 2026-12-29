package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCaseScopeExports(t *testing.T) {
	a, b := mustRead(t, example(t, 120)), mustRead(t, example(t, 150))
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	for _, f := range []string{"html", "table"} {
		var single, pair bytes.Buffer
		if err = writeSummary(&single, f, s); err != nil {
			t.Fatal(err)
		}
		if err = c.write(&pair, f); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{single.String(), pair.String()} {
			for _, line := range []string{"Expected to warn in 1 of 16 modules", "data_poisoning", "ai_analysis_engine, deepfake_shield, ransomware"} {
				if !strings.Contains(v, line) {
					t.Errorf("%s lacks %q", f, line)
				}
			}
		}
		if !strings.Contains(pair.String(), "Quiet cases in 13 of 16 modules") {
			t.Error(f, "missing comparison denominator")
		}
		if f == "html" {
			if strings.Count(single.String(), " data-warnings>") != 1 || !strings.Contains(single.String(), "Expected to warn (1)") || !strings.Contains(single.String(), "#warnings:checked~table tbody tr:not([data-warnings])") {
				t.Error("missing warning view")
			}
		}
	}
}

func TestCaseScopeMembership(t *testing.T) {
	// Use different denominators so a fixed list of module names cannot pass.
	s := summary{Modules: []moduleResult{
		{Module: "east", counts: counts{Quiet: 3, WarningExpected: 5}},
		{Module: "middle", counts: counts{Quiet: 8}},
		{Module: "west", counts: counts{WarningExpected: 8}},
		{Module: "other", counts: counts{Unscored: 8, UnscoredFlags: 2}},
	}}
	got := s.coverage()
	if got.QuietLabel() != "Quiet cases in 2 of 4 modules" || got.WarningLabel() != "Expected to warn in 2 of 4 modules" ||
		got.WarningNames() != "east, west" || got.UnscoredNames() != "other" {
		t.Fatal(got)
	}
	for i := range s.Modules {
		s.Modules[i].WarningExpected = 0
	}
	var out bytes.Buffer
	if err := s.writeHTML(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `id="warnings"`) || !strings.Contains(out.String(), "Expected to warn in 0 of 4 modules") {
		t.Fatal("empty warning scope")
	}
}
