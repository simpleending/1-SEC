package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func savedMismatchPair(t *testing.T, dir string) (string, string) {
	t.Helper()
	write := func(name string, shift int) string {
		data := exampleWithEdits(t, int64(100+shift), func(m *measurement) {
			notice := func(at int) {
				m.RecordStates = m.RecordStates[:at] + "I" + m.RecordStates[at+1:]
				m.Notices++
				m.Types["INFO/private-kind"]++
			}
			switch m.Module {
			case "api_fortress":
				// Both profiles share the first position.
				if shift != 0 {
					notice(0)
				}
			case "runtime_watcher":
				// Move a notice while preserving all totals and type counts.
				if m.Profile == "spread" {
					notice(shared + shift)
				}
			case "data_poisoning":
				if m.Profile == "repeat" && shift != 0 {
					m.Types = map[string]int{"LOW/private-kind": 992}
				}
			case "supply_chain":
				if shift != 0 {
					m.Label = "private-other"
					notice(shared)
				}
			}
		})
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("private-first", 0), write("private-second", 1)
}

func TestMismatchDiagnostics(t *testing.T) {
	dir := t.TempDir()
	a, b := savedMismatchPair(t, dir)
	path := filepath.Join(dir, "absent")
	for _, mode := range []string{"compare", "confirm"} {
		for _, format := range []string{"table", "json", "csv", "html"} {
			var out bytes.Buffer
			err := report([]string{"--" + mode, a, "--format", format, "--output", path, b}, &out, io.Discard)
			if err == nil || out.Len() != 0 {
				t.Fatal("released comparison despite different outcomes")
			}
			if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("created report", statErr)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, mode+": api_fortress/spread: individual outcomes differ\n") {
				t.Fatal(msg)
			}
			short := strings.Join(strings.Fields(msg), " ")
			for _, want := range []string{
				"No report written. Differences in 4 of 16 modules.",
				"Module Profiles Cases Flags Info only Type counts",
				"api_fortress both 1 0 1 differ",
				"data_poisoning repeat 0 0 0 differ",
				"runtime_watcher spread 2 0 2 match",
				"supply_chain both - - - labels differ",
			} {
				if !strings.Contains(short, want) {
					t.Fatalf("missing %q in %s", want, msg)
				}
			}
			for _, bad := range []string{dir, "private", "LOW/", "INFO/", "RecordStates", "p95", "SHA256", "auth_fortress"} {
				if strings.Contains(msg, bad) {
					t.Fatalf("unexpected %q in %s", bad, msg)
				}
			}
			for _, line := range strings.Split(msg, "\n") {
				if len(line) > 80 {
					t.Fatalf("long diagnostic: %q", line)
				}
			}
			var stdout bytes.Buffer
			reversed := report([]string{"--" + mode, b, a}, &stdout, io.Discard)
			if reversed == nil || reversed.Error() != msg || stdout.Len() != 0 {
				t.Fatal("asymmetric mismatch or output", reversed)
			}
		}
	}
	if err := os.WriteFile(path, []byte("preserve me"), 0600); err != nil {
		t.Fatal(err)
	}
	err := report([]string{"--compare", a, "--output", path, b}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "4 of 16") {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "preserve me" {
		t.Fatal("existing file changed", err)
	}
}

func TestMismatchReasons(t *testing.T) {
	dir := t.TempDir()
	baseline := filepath.Join(dir, "old")
	next := filepath.Join(dir, "new")
	if err := os.WriteFile(baseline, example(t, 110), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		edit        func(*measurement)
		reason, row string
	}{
		{"label", func(m *measurement) { m.Label = "private-change" }, "fixture labels differ", "both - - - labels differ"},
		{"types", func(m *measurement) {
			if m.Profile == "repeat" {
				m.Types = map[string]int{"LOW/private": 992}
			}
		}, "alert type counts differ", "repeat 0 0 0 differ"},
		{"inconsistent", func(m *measurement) {
			if m.Profile == "repeat" && m.Round == 1 {
				m.Types = map[string]int{"LOW/private": 992}
			}
		}, "inconsistent round", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited := exampleWithEdits(t, 115, func(m *measurement) {
				if m.Module == "data_poisoning" {
					tc.edit(m)
				}
			})
			if err := os.WriteFile(next, edited, 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err := report([]string{"--compare", baseline, next}, &out, io.Discard)
			if err == nil || out.Len() != 0 {
				t.Fatal("unexpected report")
			}
			msg := strings.Join(strings.Fields(err.Error()), " ")
			if !strings.Contains(msg, tc.reason) || strings.Contains(msg, "private") {
				t.Fatal(msg)
			}
			if tc.row == "" {
				if strings.Contains(msg, "Differences in") {
					t.Fatal("compared invalid pair", msg)
				}
			} else if !strings.Contains(msg, "Differences in 1 of 16 modules.") || !strings.Contains(msg, "data_poisoning "+tc.row) {
				t.Fatal(msg)
			}
		})
	}
}

func TestMismatchTransitions(t *testing.T) {
	// All sixteen pairs of states occur once. A change to both the flag
	// and the notice is one case in Flags. Shared positions occur twice.
	build := func(cost int64, prefix string) *run {
		r := mustRead(t, example(t, cost))
		for _, profile := range []string{"spread", "repeat"} {
			k := series{"auth_fortress", profile}
			for i := range rounds {
				m := r.trials[slot{k, i}]
				m.RecordStates = prefix + m.RecordStates[len(prefix):]
				m.Notices, m.Alerts, m.Flagged = 8, 8, 8
				m.Types = map[string]int{"LOW/private": 8, "INFO/private": 8}
				r.trials[slot{k, i}] = m
			}
			c := r.cases[k]
			c.UnexpectedFlags = 8
			r.cases[k] = c
		}
		k := series{"auth_fortress", "distinct"}
		c := r.cases[k]
		c.UnexpectedFlags = 8
		r.cases[k] = c
		if _, err := r.summarize(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	a := build(104, "....IIIIFFFFBBBB")
	b := build(98, ".IFB.IFB.IFB.IFB")
	s, err := a.summarize()
	if err != nil {
		t.Fatal(err)
	}
	err = s.confirm(a, b)
	if _, ok := errors.AsType[outcomeMismatch](err); !ok || s.ConfirmedSHA256 != "" {
		t.Fatal("equal totals hid changed states", err)
	}
	msg := strings.Join(strings.Fields(mismatchDetails(a, b, true)), " ")
	if !strings.Contains(msg, "Differences in 1 of 16 modules.") || !strings.Contains(msg, "auth_fortress both 12 8 4 match") ||
		!strings.Contains(msg, "auth_fortress Quiet cases 4 4") {
		t.Fatal(msg)
	}
}

func TestMismatchAllModules(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	changed := exampleWithEdits(t, 97, func(m *measurement) {
		m.RecordStates = "I" + m.RecordStates[1:]
		m.Notices = 1
		m.Types["INFO/private-kind"] = 1
	})
	if err := os.WriteFile(a, example(t, 104), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, changed, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := report([]string{"--compare", a, b}, &out, io.Discard)
	if err == nil || out.Len() != 0 {
		t.Fatal("missing mismatch")
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if !strings.Contains(msg, "Differences in 16 of 16 modules.") {
		t.Fatal(msg)
	}
	for _, route := range catalog {
		_, rest, ok := strings.Cut(msg, route.name+" both 1 0 1 differ")
		if !ok {
			t.Fatal("missing or out-of-order module", route.name, msg)
		}
		msg = rest
	}
	// A malformed run never supplies the data for a cross-run diagnostic.
	if err := os.WriteFile(a, changed[:len(changed)/2], 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--compare", a, b}, {"--confirm", b, a}, {"--compare", b, b}} {
		err = report(args, &out, io.Discard)
		if err == nil || strings.Contains(err.Error(), "Differences in") || out.Len() != 0 {
			t.Fatal("invalid input misclassified", err)
		}
	}
}
