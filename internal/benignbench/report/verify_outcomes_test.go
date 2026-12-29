package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The first item is shared by both profiles. Every unscored module
// flags it. A quiet case can also carry an informational notice.
func outcomeSample(t testing.TB, cost int64, flagged string) []byte {
	t.Helper()
	shouldFlag := func(name string) bool {
		return scope(name) != "flag-rate" || name == flagged || flagged == "all"
	}
	return exampleWithReplay(t, cost, func(m *measurement) {
		if m.Module == "data_poisoning" && m.Profile == "repeat" {
			m.Types = map[string]int{"CRITICAL/data_integrity_violation": 992}
		}
		m.Notices = 1
		m.Types["INFO/private-notice"] = 1
		first := "I"
		if shouldFlag(m.Module) {
			first = "B"
			m.Flagged++
			m.Alerts++
			m.Types["LOW/private-flag"] = 1
		}
		m.RecordStates = first + m.RecordStates[1:]
	}, func(k series, c *counts) {
		if c.Unscored > 0 {
			c.UnscoredFlags = 1
		} else if shouldFlag(k.Module) {
			c.UnexpectedFlags = 1
		}
	})
}

func TestVerifyOutcomesByModule(t *testing.T) {
	r := mustRead(t, outcomeSample(t, 120, "all"))
	s, err := r.summarize()
	if err != nil || s.Totals.UnexpectedFlags != 13 || s.Totals.UnscoredFlags != 3 {
		t.Fatalf("invalid test control: %v %+v", err, s.Totals)
	}
	err = r.verifyOutcomes(s)
	if err == nil {
		t.Fatal("accepted flags in every quiet group")
	}
	got := err.Error()
	if strings.Contains(got, "private") || !strings.Contains(got, "cannot establish one critical") {
		t.Fatal("missing warning diagnostic or exposed input", err)
	}
	last := -1
	for _, m := range s.Modules {
		if m.Quiet == 0 {
			if strings.Contains(got, m.Module) {
				t.Fatal("judged unscored module", m.Module)
			}
			continue
		}
		msg := fmt.Sprintf("%s: unexpected flags on 1 of %d quiet cases", m.Module, m.Quiet)
		pos := strings.Index(got, msg)
		if pos <= last || strings.Count(got, msg) != 1 {
			t.Fatalf("missing, repeated or unordered error %q: %s", msg, got)
		}
		last = pos
	}
	r = mustRead(t, example(t, 120))
	withSharedOutcomes(r)
	s, err = r.summarize()
	if err != nil {
		t.Fatal(err)
	}
	err = r.verifyOutcomes(s)
	if err == nil || !strings.Contains(err.Error(), "missing flags") || !strings.Contains(err.Error(), "2 of 1024 quiet cases") {
		t.Fatalf("lost a distinct failure: %v", err)
	}
}

func TestVerifyOutcomesBeforeOutput(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a := save("a", outcomeSample(t, 100, ""))
	b := save("b", outcomeSample(t, 110, ""))
	x := save("x", outcomeSample(t, 100, "api_fortress"))
	y := save("y", outcomeSample(t, 110, "api_fortress"))
	wrongType := save("wrong", example(t, 100))
	output := filepath.Join(dir, "unexpected")
	// Agreement and complete warning evidence alone permit the same
	// unexpected flag to occur in both files.
	for _, args := range [][]string{{x}, {"--confirm", x, y}, {"--compare", x, y}} {
		var out bytes.Buffer
		if err := report(append([]string{"--verify-warnings"}, args...), &out, io.Discard); err != nil || out.Len() == 0 {
			t.Fatalf("invalid control: %v", err)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{x}, "api_fortress: unexpected flags on 1 of 2016 quiet cases"},
		{[]string{"--confirm", x, y}, "unexpected flags"},
		{[]string{"--verify-warnings", "--compare", x, y}, "unexpected flags"},
		{[]string{"--compare", x, a}, "individual outcomes differ"},
		{[]string{"--confirm", b, x}, "individual outcomes differ"},
		{[]string{wrongType}, "cannot establish one critical"},
	} {
		var out bytes.Buffer
		args := append([]string{"--verify-outcomes", "--output", output}, tc.args...)
		err := report(args, &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") || out.Len() != 0 {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed check created a report")
		}
	}
	for _, args := range [][]string{
		{a}, {"--format", "rounds-csv", a}, {"--confirm", b, "--format", "csv", a},
		{"--format", "json", "--compare", a, b}, {"--format", "html", "--verify-warnings", "--compare", a, b},
	} {
		var ordinary, strict bytes.Buffer
		if err := report(args, &ordinary, io.Discard); err != nil {
			t.Fatal(err)
		}
		if err := report(append([]string{"--verify-outcomes"}, args...), &strict, io.Discard); err != nil || ordinary.Len() == 0 || !bytes.Equal(ordinary.Bytes(), strict.Bytes()) {
			t.Fatalf("strict output differs for %v: %v", args, err)
		}
	}
}

func TestFlagDirections(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(base, outcomeSample(t, 105, ""), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, outcomeSample(t, 109, "api_fortress"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(args []string, want string) {
		t.Helper()
		var out bytes.Buffer
		err := report(args, &out, io.Discard)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Fatal("unexpected output", err)
		}
		s := strings.Join(strings.Fields(err.Error()), " ")
		if want == "" {
			if strings.Contains(s, "Flag changes from") {
				t.Fatal("directed confirmation", s)
			}
		} else if !strings.Contains(s, "Flag changes from baseline to candidate") || !strings.Contains(s, want) {
			t.Fatal("wrong direction", s)
		}
		for _, line := range strings.Split(err.Error(), "\n") {
			if len(line) > 80 {
				t.Fatal("wide diagnostic", line)
			}
		}
	}
	check([]string{"--verify-outcomes", "--compare", base, next}, "api_fortress Quiet cases 1 0")
	check([]string{"--compare", next, base}, "api_fortress Quiet cases 0 1")
	check([]string{"--confirm", base, next}, "")

	a, b := mustRead(t, example(t, 100)), mustRead(t, example(t, 109))
	withSharedOutcomes(b)
	for _, r := range []*run{a, b} {
		if _, err := r.summarize(); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		from, to           *run
		quiet, warn, other string
	}{
		{a, b, "2 0", "0 3", "2 0"},
		{b, a, "0 2", "3 0", "0 2"},
	} {
		msg := strings.Join(strings.Fields(mismatchDetails(tc.from, tc.to, true)), " ")
		for _, w := range []string{"data_poisoning Quiet cases " + tc.quiet, "data_poisoning Expected warnings " + tc.warn, "deepfake_shield Unscored cases " + tc.other} {
			if strings.Count(msg, w) != 1 {
				t.Fatalf("missing %s in %s", w, msg)
			}
		}
	}
	// Different labels cannot establish that any case was added or cleared.
	for k, m := range b.trials {
		m.Label = "private-other"
		b.trials[k] = m
	}
	if _, err := b.summarize(); err != nil {
		t.Fatal(err)
	}
	msg := mismatchDetails(a, b, true)
	if strings.Contains(msg, "Flag changes from") || strings.Contains(msg, "private") {
		t.Fatal(msg)
	}
}
