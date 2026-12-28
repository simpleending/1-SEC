package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareSaved(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := example(t, 197), example(t, 97)
	base, candidate := write("a", a), write("b", b)
	identical := write("copy", a)
	changed := write("different", bytes.ReplaceAll(a, []byte("private example"), []byte("other label")))
	missing := write("partial", b[:len(b)/2])
	output := filepath.Join(dir, "comparison.json")
	for _, args := range [][]string{
		{"--compare", "", candidate}, {"--confirm=", candidate}, {"--compare", base, "--compare", candidate, candidate},
		{"--confirm", base, "--confirm", candidate, candidate}, {"--confirm", base, "--compare", candidate, candidate},
		{"--compare", base, "--confirm", candidate, candidate}, {"--compare", base, identical},
		{"--compare", missing, candidate}, {"--compare", base, missing}, {"--compare", changed, candidate},
	} {
		var dst bytes.Buffer
		err := report(append([]string{"--output", output}, args...), &dst, io.Discard)
		if err == nil || dst.Len() > 0 || strings.Contains(err.Error(), "other label") {
			t.Fatal("unverified result", args)
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"json", "csv", "table"} {
		args := []string{"--format", format, "--compare", base, candidate}
		var dst bytes.Buffer
		if err := report(args, &dst, io.Discard); err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"private example", "LOW/example", "RecordStates", dir} {
			if strings.Contains(dst.String(), marker) {
				t.Fatal("supplied content in export", format)
			}
		}
		if err := report(args, brokenWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("write failure lost", err)
		}
		switch format {
		case "json":
			var c comparison
			if err := json.Unmarshal(dst.Bytes(), &c); err != nil {
				t.Fatal(err)
			}
			if len(c.Profiles) != 32 || c.Totals.Inputs != 30720 || c.Totals.Quiet != 25216 || c.Totals.WarningExpected != 992 || c.Totals.Unscored != 4512 ||
				c.BaselineSHA256 != mustRead(t, a).digest || c.CandidateSHA256 != mustRead(t, b).digest {
				t.Fatal("comparison scope or orientation")
			}
			for i, p := range c.Profiles {
				route := catalog[i/2]
				if p.Module != route.name || p.FixtureEvent != route.event || p.Profile != []string{"spread", "repeat"}[i%2] || p.Scope != scope(route.name) || len(p.Metrics) != 5 {
					t.Fatal(p)
				}
				n := 1024
				if route.name == "deepfake_shield" {
					n = 256
				}
				if p.BatchInputs != n || p.BaselineClockNS != 20 || p.CandidateClockNS != 20 {
					t.Fatal(p)
				}
				m := p.Metrics[1]
				if m.Metric != "p95_ns" || m.Baseline != (observedRange{198, 200, 206}) || m.Candidate != (observedRange{98, 100, 106}) ||
					m.Delta != -100 || m.Percent == nil || *m.Percent != -50 || m.Ranges != "lower" {
					t.Fatal(m)
				}
				if p.Metrics[4].Percent != nil || p.Metrics[4].Ranges != "overlap" {
					t.Fatal("zero baseline")
				}
			}
		case "csv":
			rows, err := csv.NewReader(&dst).ReadAll()
			if err != nil || len(rows) != 161 || len(rows[0]) != 20 {
				t.Fatal(err)
			}
			for i, row := range rows[1:] {
				if row[0] != catalog[i/10].name || row[5] != []string{"p50_ns", "p95_ns", "p99_ns", "batch_bytes", "batch_allocs"}[i%5] ||
					row[17] != "synthetic" || len(row[18]) != 64 || row[18] == row[19] {
					t.Fatal(row)
				}
				if i%5 == 1 && strings.Join(row[6:15], ",") != "198,200,206,98,100,106,-100,-50,lower" {
					t.Fatal(row)
				}
				if i%5 >= 3 && row[13] != "" {
					t.Fatal("zero denominator", row)
				}
			}
		case "table":
			text := dst.String()
			if strings.Count(text, "-50.0") != 32 || !strings.Contains(text, "0/25216") || !strings.Contains(text, "0/992") || !strings.Contains(text, "Unscored 4512") {
				t.Fatal(text)
			}
		}
	}
	save := func(path string) error {
		return report([]string{"--format", "json", "--output", path, "--compare", base, candidate}, io.Discard, io.Discard)
	}
	if err := save(output); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{base, candidate, output} {
		before, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(save(name), os.ErrExist) {
			t.Fatal("previous file replaced")
		}
		after, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal(err)
		}
	}
}

func TestCompareEqualTotalsDifferentOutcomes(t *testing.T) {
	a, b := mustRead(t, example(t, 90)), mustRead(t, example(t, 75))
	// Move one informational notice. All aggregate counts and types remain
	// identical, and each run still has five mutually consistent rounds.
	for _, module := range []string{"runtime_watcher", "api_fortress"} {
		for j, r := range []*run{a, b} {
			for i := range rounds {
				k := slot{series{module, "spread"}, i}
				m := r.trials[k]
				pos := shared + j
				m.RecordStates = m.RecordStates[:pos] + "I" + m.RecordStates[pos+1:]
				m.Notices = 1
				m.Types["INFO/internal-marker"] = 1
				r.trials[k] = m
			}
		}
	}
	x, err := a.summarize()
	if err != nil {
		t.Fatal(err)
	}
	y, err := b.summarize()
	if err != nil || x.Totals != y.Totals {
		t.Fatal(err)
	}
	if err := y.confirm(b, a); err == nil || err.Error() != "api_fortress/spread: individual outcomes differ" || y.ConfirmedSHA256 != "" {
		t.Fatal("aggregate counts hid an outcome change", err)
	}
}

func TestCompareRange(t *testing.T) {
	a := [rounds]int64{30, 10, 50, 40, 20}
	for _, tc := range []struct {
		b     [rounds]int64
		label string
		diff  int64
	}{
		{[rounds]int64{60, 51, 90, 91, 72}, "higher", 42},
		{[rounds]int64{1, 5, 8, 4, 7}, "lower", -25},
		{[rounds]int64{50, 91, 75, 88, 100}, "overlap", 58},
		{a, "overlap", 0},
	} {
		m := change("batch_bytes", a, tc.b, false)
		if m.Ranges != tc.label || m.Delta != tc.diff || m.Percent == nil {
			t.Fatal(m)
		}
	}
	m := change("batch_allocs", [rounds]int64{}, a, false)
	if m.Ranges != "higher" || m.Percent != nil || m.Delta != 30 {
		t.Fatal(m)
	}
	large := [rounds]int64{1, math.MaxInt64, math.MaxInt64, math.MaxInt64, 2}
	m = change("batch_bytes", large, [rounds]int64{}, false)
	if m.Delta != -math.MaxInt64 || m.Percent == nil || *m.Percent != -100 {
		t.Fatal(m)
	}
}

func TestCompareClockAndBatches(t *testing.T) {
	a, b := mustRead(t, example(t, 100)), mustRead(t, example(t, 150))
	k := series{"ai_analysis_engine", "spread"}
	for i := range rounds {
		key := slot{k, i}
		x, y := a.trials[key], b.trials[key]
		// One round at clock cost is enough, even with low median overhead.
		if i == 1 {
			x.ClockNS = x.P95NS
		}
		x.Bytes, y.Bytes = 4800, 2400
		x.Allocs, y.Allocs = 100, 500
		a.trials[key], b.trials[key] = x, y
	}
	s, err := b.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	ms := c.Profiles[0].Metrics
	if ms[0].Ranges != "clock" || ms[1].Ranges != "clock" || ms[1].Percent != nil || ms[1].Delta != 50 || ms[2].Ranges != "higher" ||
		ms[3].Delta != -2400 || ms[4].Delta != 400 || c.Profiles[1].Metrics[1].Ranges != "higher" {
		t.Fatal(ms)
	}
	var dst bytes.Buffer
	if err := c.write(&dst, "csv"); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&dst).ReadAll()
	if err != nil || rows[2][13] != "" || rows[2][14] != "clock" || rows[4][13] != "-50" || rows[5][13] != "400" {
		t.Fatal(err)
	}
}
