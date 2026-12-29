package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSavedSummaryHTML(t *testing.T) {
	dir := t.TempDir()
	makeRun := func(name string, cost int64) (string, string) {
		path := filepath.Join(dir, name)
		data := example(t, cost)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path, mustRead(t, data).digest
	}
	a, primary := makeRun("private-primary", 12345)
	b, second := makeRun("private-confirmation", 54321)
	for _, confirm := range []bool{false, true} {
		args := []string{"--format", "html"}
		if confirm {
			args = append(args, "--confirm", b)
		}
		args = append(args, a)
		var out bytes.Buffer
		if err := report(args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		for _, v := range []string{"<h1>Benchmark results</h1>", `rel="icon"`, `class="brand"`, ".brand{color:#000;", "default-src 'none'", "30,720 distinct cases", "25,216 quiet cases", "992 expected", "4,512 unscored", "13 of 16", "Unscored (3)", "No unexpected flags or missed warnings.", primary} {
			if strings.Count(s, v) != 1 {
				t.Errorf("expected one %q", v)
			}
		}
		if strings.Contains(s, second) != confirm || strings.Contains(s, "Two saved runs agree") != confirm || strings.Contains(s, "No second run") == confirm {
			t.Fatal("incorrect confirmation state")
		}
		for _, v := range []string{dir, "private-", "private example", "LOW/example", "RecordStates", "ZgotmplZ", "<script", `href="https:`, `id="exceptions"`, "Benchmark comparison", ">54321</td>"} {
			if strings.Contains(s, v) {
				t.Errorf("unexpected %q", v)
			}
		}
		for _, route := range catalog {
			for _, v := range []string{`href="#time-` + route.name + `"`, `id="time-` + route.name + `"`} {
				if strings.Count(s, v) != 1 {
					t.Error(v)
				}
			}
		}
		for v, want := range map[string]int{">Spread</th>": 16, ">Repeat</th>": 16, ">12345</td>": 32, ">12348</td>": 32, ">12357</td>": 32, `class="excluded"`: 3, ">No cases</span>": 31} {
			if strings.Count(s, v) != want {
				t.Errorf("%s got %d, want %d", v, strings.Count(s, v), want)
			}
		}
		if err := report(args, brokenWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("lost write error", err)
		}
		if confirm {
			target := filepath.Join(dir, "new.html")
			save := append([]string{"--output", target}, args...)
			if err := report(save, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			if err := report(save, io.Discard, io.Discard); !errors.Is(err, os.ErrExist) {
				t.Fatal("overwrote previous report", err)
			}
			if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, out.Bytes()) {
				t.Fatal("file differs from stream", err)
			}
		}
	}
}

func TestSavedSummaryWideTiming(t *testing.T) {
	s, err := mustRead(t, example(t, 100)).summarize()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		value int64
		wide  bool
	}{{999999, false}, {1000000, true}, {1<<63 - 1, true}} {
		for _, value := range []*int64{&s.Modules[0].Spread.P99NS, &s.Modules[1].Repeat.ClockNS} {
			old := *value
			*value = tt.value
			var out bytes.Buffer
			if err := s.writeHTML(&out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `class="timings wide"`) != tt.wide ||
				!strings.Contains(out.String(), ">"+strconv.FormatInt(tt.value, 10)+"</td>") {
				t.Fatal(tt)
			}
			*value = old
		}
	}
}

func TestSavedSummaryExceptions(t *testing.T) {
	s, err := mustRead(t, example(t, 100)).summarize()
	if err != nil {
		t.Fatal(err)
	}
	// A module with both kinds of exception counts once. Unscored flags
	// have no expectation and cannot count as unexpected.
	s.Totals = counts{}
	for i := range s.Modules {
		m := &s.Modules[i]
		switch m.Module {
		case "data_poisoning":
			m.UnexpectedFlags, m.WarningMissing = 2, 3
		case "supply_chain":
			m.UnexpectedFlags = 1
		case "deepfake_shield":
			m.UnscoredFlags = 4
		}
		s.Totals.add(m.counts)
	}
	var out bytes.Buffer
	if err := writeSummary(&out, "html", s); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]int{"Exceptions (2)": 1, `class="issue"`: 2, `class="excluded"`: 3, `>2</strong> <span>of 1,024`: 1, `>3</strong> <span>of 992`: 1, `>4</strong> <span>of 480`: 1, "No unexpected flags": 0} {
		if got := strings.Count(out.String(), v); got != want {
			t.Errorf("%q got %d, want %d", v, got, want)
		}
	}
}
