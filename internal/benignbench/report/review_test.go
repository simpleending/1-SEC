package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopiedMeasurements(t *testing.T) {
	data := example(t, 120)
	dir := t.TempDir()
	original := filepath.Join(dir, "original")
	if err := os.WriteFile(original, data, 0600); err != nil {
		t.Fatal(err)
	}
	for name, copyData := range map[string][]byte{
		"CRLF":     bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")),
		"metadata": bytes.Replace(data, []byte(`"Action":"start"`), []byte(`"Elapsed":0.8,"Time":"PRIVATE","Action":"start"`), 1),
		"spacing":  bytes.ReplaceAll(data, []byte(`{"Action"`), []byte(`{ "Action"`)),
	} {
		t.Run(name, func(t *testing.T) {
			copyPath := filepath.Join(dir, name)
			if err := os.WriteFile(copyPath, copyData, 0600); err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(data, copyData) {
				t.Fatal("expected distinct file bytes")
			}
			for _, mode := range []string{"--confirm", "--compare"} {
				file := filepath.Join(dir, name+mode+".json")
				var dst bytes.Buffer
				err := report([]string{mode, copyPath, "--format", "json", "--output", file, original}, &dst, io.Discard)
				if err == nil || !strings.Contains(err.Error(), "identical measurements") || strings.Contains(err.Error(), "PRIVATE") || dst.Len() != 0 {
					t.Errorf("%s accepted or misidentified a reformatted copy: %v", mode, err)
				}
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Errorf("%s produced a report", mode)
				}
			}
		})
	}
}

func TestRecheckClearsConfirmation(t *testing.T) {
	a, b := mustRead(t, example(t, 90)), mustRead(t, example(t, 120))
	s, err := a.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.confirm(a, b); err != nil || s.ConfirmedSHA256 != b.digest {
		t.Fatal("missing valid confirmation", err)
	}
	if err := s.confirm(a, a); err == nil || s.ConfirmedSHA256 != "" {
		t.Fatal("failed recheck left a prior confirmation")
	}
}

// Distinct observations can produce the same reported medians. Check the last
// slot as well as the first, including fields outside the percentile table.
func TestSameMediansDifferentSamples(t *testing.T) {
	src := example(t, 100)
	a := mustRead(t, src)
	b := mustRead(t, bytes.ReplaceAll(src, []byte("\n"), []byte("\r\n")))
	k := slot{series{catalog[len(catalog)-1].name, "repeat"}, rounds - 1}
	for name, alter := range map[string]func(*measurement){
		"clock":       func(m *measurement) { m.ClockNS++ },
		"wall":        func(m *measurement) { m.WallNS++ },
		"p50":         func(m *measurement) { m.MedianNS-- },
		"p95":         func(m *measurement) { m.P95NS++ },
		"p99":         func(m *measurement) { m.P99NS++ },
		"bytes":       func(m *measurement) { m.Bytes++ },
		"allocations": func(m *measurement) { m.Allocs++ },
	} {
		t.Run(name, func(t *testing.T) {
			value := a.trials[k]
			alter(&value)
			b.trials[k] = value
			s, err := a.summarize()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.confirm(a, b); err != nil {
				t.Fatal("rejected distinct observation", err)
			}
			c := compareRuns(a, b, s)
			if len(c.MixedProfiles) != 0 {
				t.Fatal("spurious tradeoff")
			}
			for _, r := range c.RangeCounts {
				if r.Overlap != 32 || r.Lower+r.Higher+r.Clock != 0 {
					t.Fatal("a single different round split overlapping ranges", r)
				}
			}
			for _, p := range c.Profiles {
				for _, m := range p.Metrics {
					if m.Delta != 0 {
						t.Fatal("median changed", m)
					}
				}
			}
		})
	}
}

func TestComparisonPercentBounds(t *testing.T) {
	for _, tc := range []struct {
		a, b  int64
		clock bool
		want  string
	}{
		{0, 1, false, "-"},
		{2, 1, true, "-"},
		{3000, 3000, false, "0.0"},
		{3000, 0, false, "-100.0"},
		{3000, 1, false, ">-100"},
		{1000, 1001, false, "+0.1"},
		{1000, 999, false, "-0.1"},
		{1 << 60, 1<<60 - 1, false, "-8.7e-17"},
		{1 << 60, 1<<60 + 1, false, "+8.7e-17"},
	} {
		// A single round at clock cost is supplied by the comparison caller.
		a, b := [rounds]int64{}, [rounds]int64{}
		for i := range rounds {
			a[i], b[i] = tc.a, tc.b
		}
		m := change("batch_bytes", a, b, tc.clock)
		if got := m.percentLabel(); got != tc.want {
			t.Errorf("%d to %d: got %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAllRangeDirections(t *testing.T) {
	var p []profileChange
	for i := range 32 {
		row := profileChange{Module: catalog[i/2].name, Profile: []string{"spread", "repeat"}[i%2]}
		for j, name := range []string{"p50_ns", "p95_ns", "p99_ns", "batch_bytes", "batch_allocs"} {
			labels := []string{"higher", "lower", "overlap", "clock"}
			if j >= 3 {
				labels = []string{"lower", "higher", "overlap", "overlap"}
			}
			row.Metrics = append(row.Metrics, metricChange{Metric: name, Ranges: labels[(i+j)%4]})
		}
		p = append(p, row)
	}
	totals, mixed := reviewProfiles(p)
	if len(totals) != 5 || len(mixed) == 0 {
		t.Fatal(totals, mixed)
	}
	for i, r := range totals {
		if r.Lower != 8 || r.Higher != 8 || r.Overlap+r.Clock != 16 || i >= 3 && r.Clock != 0 || i < 3 && r.Clock != 8 {
			t.Fatal(r)
		}
	}
	totals, mixed = reviewProfiles([]profileChange{{Metrics: []metricChange{
		{Metric: "p50_ns", Ranges: "clock", Delta: 100},
		{Metric: "p95_ns", Ranges: "overlap", Delta: 100},
		{Metric: "p99_ns", Ranges: "lower", Delta: -100},
	}}})
	if len(mixed) != 0 || totals[0].Clock != 1 || totals[1].Overlap != 1 {
		t.Fatal("clock or overlap counted as a direction")
	}
}

func TestCompareSmallPercent(t *testing.T) {
	for _, delta := range []int64{-1, 1} {
		a, b := mustRead(t, example(t, 9997)), mustRead(t, example(t, 9997+delta))
		s, err := b.summarize()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.confirm(b, a); err != nil {
			t.Fatal(err)
		}
		c := compareRuns(a, b, s)
		var out bytes.Buffer
		if err := c.write(&out, "table"); err != nil {
			t.Fatal(err)
		}
		want := "+0.01"
		if delta < 0 {
			want = "-0.01"
		}
		if strings.Count(out.String(), want) != 32 {
			t.Fatalf("one nanosecond was rounded away: %s", strings.Split(out.String(), "\n")[5])
		}
	}
}

func TestCompareProfileTradeoffs(t *testing.T) {
	a, b := mustRead(t, example(t, 200)), mustRead(t, example(t, 100))
	for i := range rounds {
		k := slot{series{"api_fortress", "repeat"}, i}
		v := b.trials[k]
		v.P99NS = 280
		v.Bytes = 800
		v.Allocs = 12
		b.trials[k] = v
		k = slot{series{"runtime_watcher", "spread"}, i}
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
	if err := s.confirm(b, a); err != nil {
		t.Fatal(err)
	}
	c := compareRuns(a, b, s)
	var table, raw bytes.Buffer
	if err := c.write(&table, "table"); err != nil {
		t.Fatal(err)
	}
	if err := c.write(&raw, "json"); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Mixed directions", "api_fortress/repeat", "Lower   p50_ns, p95_ns", "Higher  p99_ns, batch_bytes, batch_allocs"} {
		if !strings.Contains(table.String(), label) {
			t.Errorf("missing %q", label)
		}
	}
	var view struct {
		RangeCounts []struct {
			Metric                        string
			Lower, Higher, Overlap, Clock int
		}
		MixedProfiles []struct {
			Module, Profile string
			Lower, Higher   []string
		}
	}
	if err := json.Unmarshal(raw.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.RangeCounts) != 5 || len(view.MixedProfiles) != 1 {
		t.Fatalf("missing summary: %+v", view)
	}
	p := view.MixedProfiles[0]
	if p.Module != "api_fortress" || p.Profile != "repeat" || strings.Join(p.Lower, ",") != "p50_ns,p95_ns" || strings.Join(p.Higher, ",") != "p99_ns,batch_bytes,batch_allocs" {
		t.Fatal(p)
	}
	for i, r := range view.RangeCounts {
		if r.Metric != c.Profiles[0].Metrics[i].Metric || [4]int{r.Lower, r.Higher, r.Overlap, r.Clock} != [][4]int{{31, 0, 0, 1}, {31, 0, 0, 1}, {31, 1, 0, 0}, {0, 1, 31, 0}, {0, 1, 31, 0}}[i] {
			t.Fatal(r)
		}
	}
}
