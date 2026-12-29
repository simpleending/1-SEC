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

func savedWarnings(t *testing.T, cost int64, edit func(*measurement)) []byte {
	t.Helper()
	return exampleWithEdits(t, cost, func(m *measurement) {
		if m.Module != "data_poisoning" || m.Profile != "repeat" {
			return
		}
		// Information can accompany an alert without changing the score.
		m.RecordStates = m.RecordStates[:shared] + "B" + m.RecordStates[shared+1:]
		m.Notices = 1
		m.Types = map[string]int{"CRITICAL/data_integrity_violation": 992, "INFO/note": 1}
		if edit != nil {
			edit(m)
		}
	})
}

func TestVerifyWarningsEvidence(t *testing.T) {
	const kind = "CRITICAL/data_integrity_violation"
	for _, tc := range []struct {
		name string
		edit func(*measurement)
		ok   bool
	}{
		{"one per case", nil, true},
		{"different type", func(m *measurement) { delete(m.Types, kind); m.Types["CRITICAL/private"] = 992 }, false},
		{"different severity", func(m *measurement) { delete(m.Types, kind); m.Types["HIGH/data_integrity_violation"] = 992 }, false},
		{"ambiguous placement", func(m *measurement) { m.Alerts++; m.Types["LOW/private"] = 1 }, false},
		{"duplicate", func(m *measurement) { m.Alerts++; m.Types[kind]++ }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := mustRead(t, savedWarnings(t, 100, tc.edit))
			s, err := r.summarize()
			if err != nil || s.Totals.WarningMissing != 0 || s.Totals.WarningExpected != 992 {
				t.Fatalf("invalid legacy control: %v", err)
			}
			err = r.verifyWarnings()
			if (err == nil) != tc.ok || err != nil && strings.Contains(err.Error(), "private") {
				t.Fatalf("verification: %v", err)
			}
		})
	}
	// Consistent replay and distinct counts can still include a missed warning.
	r := mustRead(t, example(t, 100))
	withSharedOutcomes(r)
	if _, err := r.summarize(); err != nil {
		t.Fatal(err)
	}
	if err := r.verifyWarnings(); err == nil {
		t.Fatal("miss accepted")
	}
}

func TestVerifyWarningsBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := save("a", savedWarnings(t, 100, nil))
	second := save("b", savedWarnings(t, 107, nil))
	wrong := save("wrong", example(t, 108))
	ambiguous := save("extra", savedWarnings(t, 108, func(m *measurement) {
		m.Alerts++
		m.Types["LOW/private"] = 1
	}))
	dst := filepath.Join(dir, "result")
	for _, args := range [][]string{
		{wrong}, {ambiguous}, {"--confirm", wrong, first}, {"--compare", ambiguous, first}, {"--compare", first, wrong},
	} {
		var out bytes.Buffer
		err := report(append([]string{"--verify-warnings", "--output", dst}, args...), &out, io.Discard)
		if err == nil || strings.Contains(err.Error(), "private") || out.Len() != 0 {
			t.Fatalf("invalid output %v: %v", args, err)
		}
		if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed check wrote a file")
		}
	}
	for _, args := range [][]string{
		{first}, {"--confirm", first, second}, {"--compare", first, second},
	} {
		var ordinary, strict bytes.Buffer
		if err := report(args, &ordinary, io.Discard); err != nil {
			t.Fatal(err)
		}
		if err := report(append([]string{"--verify-warnings"}, args...), &strict, io.Discard); err != nil || strict.Len() == 0 || !bytes.Equal(ordinary.Bytes(), strict.Bytes()) {
			t.Fatalf("output changed: %v", err)
		}
	}
	var original bytes.Buffer
	if err := report([]string{ambiguous}, &original, io.Discard); err != nil || original.Len() == 0 {
		t.Fatalf("ordinary score unavailable: %v", err)
	}
}
