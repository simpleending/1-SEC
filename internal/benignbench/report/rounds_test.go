package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Keep the median clock cost below every median, even when one particular
// round touches its own clock cost. The confirmation is deliberately different.
func TestClockLimitHiddenByMedian(t *testing.T) {
	r := mustRead(t, exampleWithEdits(t, 100, func(m *measurement) {
		if m.Module == catalog[0].name && m.Profile == "spread" && m.Round == 1 {
			m.ClockNS = m.P95NS
		}
	}))
	s, err := r.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.confirm(r, mustRead(t, example(t, 200))); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		format string
		want   []string
	}{
		{"table", []string{"100*", "103*", "1 of 32 profiles"}},
		{"json", []string{`"ClockLimited": {`, `"P50": 1`, `"P95": 1`, `"P99": 0`}},
		{"html", []string{`100<sup aria-hidden="true">*</sup>`, `103<sup aria-hidden="true">*</sup>`, `aria-describedby="units clock-note"`, `class="clock-key"`, "1 of 32 profiles", "1 of 5 rounds at or below clock cost"}},
	} {
		var b bytes.Buffer
		if err = writeSummary(&b, tt.format, s); err != nil {
			t.Fatal(err)
		}
		for _, want := range tt.want {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s missing %q", tt.format, want)
			}
		}
		if tt.format == "table" && (strings.Contains(b.String(), "112*") || strings.Contains(b.String(), "20*")) {
			t.Error("unaffected timing or clock marked")
		}
		if tt.format == "json" && strings.Count(b.String(), "ClockLimited") != 1 {
			t.Error("unexpected limit count")
		}
		if tt.format == "html" && strings.Count(b.String(), `<sup aria-hidden="true">*</sup>`) != 2 {
			t.Error("unexpected marked cells")
		}
	}
}

func TestRoundClockPairing(t *testing.T) {
	// The highest clock cost is well above the lowest timing, but only a
	// comparison within the same round can establish a precision limit.
	normal := mustRead(t, exampleWithEdits(t, 100, func(m *measurement) {
		if m.Round == 4 {
			m.ClockNS = 600
			m.MedianNS = 601
			m.P95NS = 602
			m.P99NS = 603
		}
	}))
	s, err := normal.summarize()
	if err != nil || s.limitedProfiles() != 0 {
		t.Fatal(s.limitedProfiles(), err)
	}
	affected := mustRead(t, exampleWithEdits(t, 200, func(m *measurement) {
		if m.Profile != "repeat" {
			return
		}
		switch m.Round {
		case 0:
			m.MedianNS = 0
			m.ClockNS = 0
		case 1:
			m.ClockNS = m.P95NS
		case 2:
			m.ClockNS = m.P99NS
		case 3:
			m.ClockNS = m.P99NS + 1
		}
	}))
	if err := s.confirm(normal, affected); err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if err := writeSummary(&plain, "html", s); err != nil || strings.Contains(plain.String(), `id="clock-note"`) || strings.Contains(plain.String(), `<sup`) {
		t.Fatal("confirmation changed primary timing limits", err)
	}
	other, err := affected.summarize()
	if err != nil || other.limitedProfiles() != 16 {
		t.Fatal("expected one affected profile per module", err)
	}
	for _, row := range other.Modules {
		if row.Spread.Limited() || row.Repeat.ClockLimited != (clockLimits{4, 3, 2}) {
			t.Fatal(row.Module, row.Spread, row.Repeat)
		}
	}
	for _, pair := range [][2]*run{{normal, affected}, {affected, normal}} {
		for _, row := range compareRuns(pair[0], pair[1], s).Profiles {
			for i, m := range row.Metrics {
				if (m.Ranges == "clock") != (i < 3 && row.Profile == "repeat") {
					t.Fatal(row.Module, row.Profile, m)
				}
			}
		}
	}
}

func TestSavedRoundExport(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	data := exampleWithEdits(t, 100, func(m *measurement) {
		m.Bytes = 1<<63 - 1
		m.Allocs = 7
		if m.Round == 0 {
			m.ClockNS = m.P95NS
		}
		if m.Round == 4 {
			m.ClockNS = m.P99NS + 1
		}
	})
	a := save("private-primary", data)
	other := example(t, 400)
	b := save("private-confirmation", other)
	r, second := mustRead(t, data), mustRead(t, other)
	for _, confirm := range []bool{false, true} {
		args := []string{"--format", "rounds-csv"}
		digest := ""
		if confirm {
			args = append(args, "--confirm", b)
			digest = second.digest
		}
		args = append(args, a)
		var out bytes.Buffer
		if err := report(args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{dir, "private", "RecordStates", "LOW/example"} {
			if strings.Contains(out.String(), private) {
				t.Fatal("unexpected input detail", private)
			}
		}
		rows, err := csv.NewReader(bytes.NewReader(out.Bytes())).ReadAll()
		if err != nil || len(rows) != 161 {
			t.Fatal("missing measurements", len(rows), err)
		}
		if strings.Join(rows[0], ",") != "module,profile,round_index,batch_inputs,p50_ns,p95_ns,p99_ns,clock_ns,p50_at_clock,p95_at_clock,p99_at_clock,batch_bytes,batch_allocs,sample_kind,scope,fixture_event,source_sha256,confirmed_sha256" {
			t.Fatal(rows[0])
		}
		for i, row := range rows[1:] {
			route := catalog[i/(rounds*2)]
			profile := []string{"spread", "repeat"}[(i/rounds)%2]
			j := i % rounds
			m := r.trials[slot{series{route.name, profile}, j}]
			if row[0] != route.name || row[1] != profile || row[2] != strconv.Itoa(j) || row[3] != strconv.Itoa(m.Samples) ||
				row[4] != "100" || row[5] != strconv.FormatInt(m.P95NS, 10) || row[6] != "112" || row[7] != strconv.FormatInt(m.ClockNS, 10) ||
				row[8] != strconv.FormatBool(j == 0 || j == 4) || row[9] != row[8] || row[10] != strconv.FormatBool(j == 4) ||
				row[11] != "9223372036854775807" || row[12] != "7" || row[13] != "synthetic" || row[14] != scope(route.name) || row[15] != route.event || row[16] != r.digest || row[17] != digest {
				t.Fatalf("row %d: %v", i, row)
			}
		}
		if err := report(args, brokenWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("lost writer error", err)
		}
		if confirm {
			dst := filepath.Join(dir, "timings.csv")
			saveArgs := append([]string{"--output", dst}, args...)
			if err := report(saveArgs, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			if err := report(saveArgs, io.Discard, io.Discard); !errors.Is(err, os.ErrExist) {
				t.Fatal("allowed overwrite", err)
			}
			if saved, err := os.ReadFile(dst); err != nil || !bytes.Equal(saved, out.Bytes()) {
				t.Fatal("file differs", err)
			}
		}
	}
	bad := save("partial", data[:len(data)/2])
	left, right := savedMismatchPair(t, dir)
	for _, args := range [][]string{{"--compare", b, a}, {"--confirm", bad, a}, {"--confirm", left, right}, {"--confirm", a, a}, {bad}} {
		var out bytes.Buffer
		dst := filepath.Join(dir, "absent.csv")
		err := report(append([]string{"--format", "rounds-csv", "--output", dst}, args...), &out, io.Discard)
		if err == nil || out.Len() != 0 {
			t.Fatal("unexpected output", args)
		}
		if _, err = os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("left partial file", err)
		}
	}
}
