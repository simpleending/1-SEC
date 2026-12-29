package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSampleRun(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fixture.jsonl")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRejectReorderedTimings(t *testing.T) {
	base := writeSampleRun(t, example(t, 100))
	// The same 160 observations, with different permutations in each profile.
	shuffled := exampleWithEdits(t, 100, func(m *measurement) {
		j := (m.Round + 1) % rounds
		if m.Profile == "repeat" {
			j = rounds - 1 - m.Round
		}
		m.P95NS = 100 + []int64{9, 1, 3, 2, 7}[j]
	})
	copyPath := writeSampleRun(t, shuffled)
	for _, mode := range []string{"--confirm", "--compare"} {
		var out bytes.Buffer
		path := filepath.Join(t.TempDir(), "unused.json")
		err := report([]string{mode, base, "--output", path, "--format", "json", copyPath}, &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "identical measurements") || out.Len() != 0 {
			t.Errorf("%s accepted reordered timings: %v", mode, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s created a report", mode)
		}
	}
}

func TestReorderedRoundMultiplicity(t *testing.T) {
	// Equal per-column ranges do not imply the same individual batches.
	a := profileSamples{{1, 2}, {3, 4}, {5, 6}, {7, 8}, {9, 10}}
	b := a
	b[0][0], b[1][0] = b[1][0], b[0][0]
	if a.sameAs(b) {
		t.Fatal("lost the association between columns")
	}
	// One occurrence of a repeated value cannot serve two rows.
	x := profileSamples{{1}, {1}, {2}, {2}, {3}}
	y := profileSamples{{3}, {2}, {1}, {2}, {1}}
	if !x.sameAs(y) {
		t.Fatal("reordered observations")
	}
	y[1] = batchSample{1}
	if x.sameAs(y) || y.sameAs(x) {
		t.Fatal("lost duplicate count")
	}
	// Exercise all five possible positions, including the last, in every ordering.
	n := 0
	var check func(int)
	check = func(i int) {
		if i == len(b) {
			if !a.sameAs(b) {
				t.Fatal(b)
			}
			n++
			return
		}
		for j := i; j < len(b); j++ {
			b[i], b[j] = b[j], b[i]
			check(i + 1)
			b[i], b[j] = b[j], b[i]
		}
	}
	b = a
	check(0)
	if n != 120 {
		t.Fatal(n)
	}
}

func TestVerifyRoundsWithinProfiles(t *testing.T) {
	r := mustRead(t, example(t, 100))
	if err := r.verifyRounds(nil, ""); err != nil {
		t.Fatalf("unrelated profiles shared values: %v", err)
	}
	for _, route := range catalog {
		for _, profile := range []string{"spread", "repeat"} {
			k := series{route.name, profile}
			from, to := slot{k, 1}, slot{k, 4}
			prior := r.trials[to]
			m := r.trials[from]
			m.Round = 4
			r.trials[to] = m
			err := r.verifyRounds(nil, "")
			if err == nil || !strings.Contains(err.Error(), route.name+"/"+profile+": primary round 4 matches all seven measurements from primary round 1") || strings.Contains(err.Error(), "\n") {
				t.Fatalf("%v: %v", k, err)
			}
			r.trials[to] = prior
		}
	}
}

func TestVerifyRoundsAcrossFiles(t *testing.T) {
	baseline := writeSampleRun(t, example(t, 100))
	// Only the last profile shares one complete observation. Match across
	// different indices. Use a separate tied pair for the single-run check.
	candidate := writeSampleRun(t, exampleWithEdits(t, 200, func(m *measurement) {
		if m.Module == "supply_chain" && m.Profile == "repeat" && m.Round == 4 {
			m.MedianNS, m.P95NS, m.P99NS = 100, 101, 112
		}
	}))
	tied := writeSampleRun(t, exampleWithEdits(t, 300, func(m *measurement) {
		if m.Module == "api_fortress" && m.Profile == "repeat" && m.Round == 3 {
			m.P95NS = 309
		}
	}))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{tied}, "api_fortress/repeat: primary round 3 matches all seven measurements from primary round 0"},
		{[]string{"--compare", baseline, candidate}, "supply_chain/repeat: candidate round 4 matches all seven measurements from baseline round 1"},
		{[]string{"--confirm", candidate, baseline}, "supply_chain/repeat: confirmation round 4 matches all seven measurements from primary round 1"},
		{[]string{"--compare", tied, baseline}, "api_fortress/repeat: baseline round 3 matches all seven measurements from baseline round 0"},
	} {
		if err := report(tc.args, io.Discard, io.Discard); err != nil {
			t.Fatal("default behavior", err)
		}
		path := filepath.Join(t.TempDir(), "unused.html")
		args := append([]string{"--verify-rounds", "--format", "html", "--output", path}, tc.args...)
		var out bytes.Buffer
		err := report(args, &out, io.Discard)
		if err == nil || err.Error() != tc.want || out.Len() != 0 {
			t.Fatalf("got %v, want %s", err, tc.want)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("unexpected output")
		}
	}
}

func TestVerifyRoundsPreservesOutput(t *testing.T) {
	a := writeSampleRun(t, outcomeSample(t, 100, ""))
	b := writeSampleRun(t, outcomeSample(t, 150, ""))
	for _, args := range [][]string{{"--format", "rounds-csv", a}, {"--confirm", a, "--format", "csv", b}, {"--compare", a, "--format", "json", b}, {"--compare", a, "--format", "html", b}, {"--compare", a, b}} {
		var plain, checked bytes.Buffer
		if err := report(args, &plain, io.Discard); err != nil {
			t.Fatal(err)
		}
		if err := report(append([]string{"--verify-rounds", "--verify-outcomes"}, args...), &checked, io.Discard); err != nil || plain.Len() == 0 || !bytes.Equal(plain.Bytes(), checked.Bytes()) {
			t.Fatal("changed output", err)
		}
	}
}
