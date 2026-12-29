package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Build only saved output records. No handlers or product packages are used.
func example(t testing.TB, cost int64) []byte {
	t.Helper()
	return exampleWithEdits(t, cost, nil)
}

// Edits here leave the independent replay summaries unchanged.
func exampleWithEdits(t testing.TB, cost int64, edit func(*measurement)) []byte {
	t.Helper()
	return exampleWithReplay(t, cost, edit, nil)
}

// Keep the replay independent of the measured states. Tests for valid
// recorded exceptions supply their own expected counts for each profile.
func exampleWithReplay(t testing.TB, cost int64, edit func(*measurement), replayEdit func(series, *counts)) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	emit := func(action, test, output string) {
		if err := enc.Encode(testEvent{action, packageName, test, output}); err != nil {
			t.Fatal(err)
		}
	}
	line := func(test, prefix string, v any) {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		raw := prefix + " " + string(body) + "\n"
		if len(raw) > 1024 {
			emit("output", test, raw[:1024])
			raw = raw[1024:]
		}
		emit("output", test, raw)
	}
	emit("start", "", "")
	emit("run", testName, "")
	for _, route := range catalog {
		name := route.name
		n := 1024
		if name == "deepfake_shield" {
			n = 256
		}
		expected := func(profile string) counts {
			total := n
			if profile == "distinct" {
				total = 2*n - 32
			}
			c := counts{Inputs: total, Receipts: total, Quiet: total}
			if scope(name) != "flag-rate" {
				c.Quiet, c.Unscored = 0, total
			}
			if name == "data_poisoning" && profile != "spread" {
				c.Quiet -= 992
				c.WarningExpected = 992
			}
			if replayEdit != nil {
				replayEdit(series{name, profile}, &c)
			}
			return c
		}
		for round := range 5 {
			sub := fmt.Sprintf("%s/%s-%d", testName, name, round)
			emit("run", sub, "")
			for _, p := range []string{"spread", "repeat"} {
				m := measurement{
					Module: name, Profile: p, Round: round, Label: "private example", Scope: scope(name), Event: route.event,
					Samples: n, Reported: n, Types: map[string]int{}, RecordStates: strings.Repeat(".", n),
					ClockNS: 20, WallNS: 10000000, MedianNS: cost, P95NS: cost + []int64{9, 1, 3, 2, 7}[round], P99NS: cost + 12,
				}
				if name == "data_poisoning" && p == "repeat" {
					m.RecordStates = strings.Repeat(".", 32) + strings.Repeat("F", 992)
					m.Flagged, m.Alerts = 992, 992
					m.Types["LOW/example"] = 992
				}
				if edit != nil {
					edit(&m)
				}
				line(sub, "MEASURE", m)
				if round == 4 {
					line(sub, "CASES", replay{name, p, scope(name), expected(p)})
				}
			}
			if round == 4 {
				line(sub, "DISTINCT", replay{name, "distinct", scope(name), expected("distinct")})
			}
			emit("pass", sub, "")
		}
	}
	emit("pass", testName, "")
	emit("pass", "", "")
	return b.Bytes()
}

// The input is generated outside the timer. Exercise the whole reader,
// including checks on the replay summaries, without importing a handler.
func BenchmarkReadSaved(b *testing.B) {
	data := example(b, 100)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r, err := readRun(bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		s, err := r.summarize()
		if err != nil || s.Totals.Inputs != 30720 {
			b.Fatal("incomplete report", err)
		}
	}
}

func mustRead(t *testing.T, data []byte) *run {
	t.Helper()
	r, err := readRun(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSavedRuns(t *testing.T) {
	primary := mustRead(t, example(t, 100))
	check := mustRead(t, example(t, 200))
	s, err := primary.summarize()
	if err != nil {
		t.Fatal(err)
	}
	if s.Totals != (counts{Inputs: 30720, Receipts: 30720, Quiet: 25216, WarningExpected: 992, Unscored: 4512}) || s.ScoredModules != 13 || len(s.Modules) != 16 {
		t.Fatal(s.Totals)
	}
	if err = s.confirm(primary, primary); err == nil {
		t.Fatal("accepted duplicate file")
	}
	if err = s.confirm(primary, check); err != nil {
		t.Fatal(err)
	}
	if s.ConfirmedSHA256 == "" || s.Modules[0].Spread.P95NS != 103 || s.Modules[0].Repeat.P95NS != 103 {
		t.Fatal("wrong timing source or median")
	}
	// Same number of flags, different type. Keep the second run consistent
	// across all five rounds, so only the comparison can catch this.
	for i := range 5 {
		k := slot{series{"data_poisoning", "repeat"}, i}
		m := check.trials[k]
		m.Types = map[string]int{"LOW/other": 992}
		check.trials[k] = m
	}
	if _, err = check.summarize(); err != nil {
		t.Fatal(err)
	}
	if s.confirm(primary, check) == nil {
		t.Fatal("different outcomes accepted")
	}
}

func TestScoring(t *testing.T) {
	// Two warnings on a position still count once. Information alone is quiet.
	c := score(series{"data_poisoning", "repeat"}, "BI"+strings.Repeat(".", 30)+"IFB.", 0)
	if c != (counts{Inputs: 36, Receipts: 36, Quiet: 32, UnexpectedFlags: 1, WarningExpected: 4, WarningMissing: 2}) {
		t.Fatal(c)
	}
	if got := score(series{"ransomware", "spread"}, "IFB.", 0); got.Unscored != 4 || got.UnscoredFlags != 2 || got.Quiet != 0 {
		t.Fatal(got)
	}
	if ratio(0, 0) != "-" || ratio(0, 8) != "0/8" {
		t.Fatal("missing denominator")
	}
}

func TestIncomplete(t *testing.T) {
	good := example(t, 100)
	for name, data := range map[string][]byte{
		"no final pass":       good[:bytes.LastIndexByte(good[:len(good)-1], '\n')+1],
		"trailing second run": bytes.Repeat(good, 2),
		"failed":              bytes.Replace(good, []byte(`"pass"`), []byte(`"fail"`), 1),
		"skipped":             bytes.Replace(good, []byte(`"pass"`), []byte(`"skip"`), 1),
		"duplicate action":    bytes.Replace(good, []byte(`"start"`), []byte(`"fail","Action":"start"`), 1),
		"foreign package":     bytes.Replace(good, []byte(packageName), []byte("example"), 1),
		"blank measurement":   bytes.Replace(good, []byte("MEASURE "), []byte("REMOVED "), 1),
		"long line":           bytes.Repeat([]byte{' '}, maxLine+1),
		"invalid UTF8":        append([]byte{0xff}, good...),
	} {
		t.Run(name, func(t *testing.T) {
			r, err := readRun(bytes.NewReader(data))
			if err == nil {
				_, err = r.summarize()
			}
			if err == nil {
				t.Fatal("accepted incomplete run")
			}
		})
	}
}

func TestDuplicateRound(t *testing.T) {
	r := mustRead(t, example(t, 100))
	m := r.trials[slot{series{"api_fortress", "repeat"}, 0}]
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.record(testName+"/api_fortress-0", "MEASURE "+string(data)); err == nil {
		t.Fatal("accepted a duplicate round")
	}
	m.MedianNS, m.P95NS = 0, 0
	if m.valid(m.Event) {
		t.Fatal("zero p95 cannot pass the source benchmark")
	}
}

func TestSavedEventFields(t *testing.T) {
	const doc = `{"Time":"2026-01-01T01:02:03Z","Package":"example","Output":"a\nb\t\"c\"","Action":"output","Test":"example/sub","Elapsed":1.25,"FailedBuild":""}`
	var e testEvent
	if err := object([]byte(" \t"+doc+"\r\n"), nil, &e); err != nil || e != (testEvent{Package: "example", Action: "output", Output: "a\nb\t\"c\"", Test: "example/sub"}) {
		t.Fatal(e, err)
	}
	for _, raw := range []string{
		"", `{"Action":"run"`, `{"Action":"run"]`, `{"Action":"run",}`, doc + "{}", doc + "null", doc + "\u00a0",
		`{"Action":"run","\u0041ction":"pass"}`, `{"Action":"run","action":"pass"}`,
		`{"Action":null}`, `{"Action":1}`, `{"Package":{}}`, `{"Output":[]}`, `{"Test":false}`, `{"Time":3}`,
		`{"Elapsed":-1}`, `{"Elapsed":"1.1"}`, `{"Elapsed":null}`, `{"Extra":1}`, `{"FailedBuild":"example"}`,
	} {
		if object([]byte(raw), nil, new(testEvent)) == nil {
			t.Errorf("accepted malformed event %q", raw)
		}
	}
	// Any build failure marker invalidates even an otherwise passing file.
	data := example(t, 100)
	bad := bytes.Replace(data, []byte(`"Action":"start"`), []byte(`"Action":"start","FailedBuild":"example"`), 1)
	if _, err := readRun(bytes.NewReader(bad)); err == nil {
		t.Fatal("accepted failed build")
	}
}

func TestRecordShape(t *testing.T) {
	for _, raw := range []string{
		`{"Inputs":1}`, `{"Inputs":1,"Flags":null}`, `{"Inputs":1,"Flags":1,"Flags":0}`, `{"Inputs":1,"flags":0}`,
	} {
		if object([]byte(raw), []string{"Inputs", "Flags"}, new(map[string]int)) == nil {
			t.Fatal(raw)
		}
	}
	if object([]byte(`{"Types":{"INFO/a":1,"INFO/a":2}}`), []string{"Types"}, new(measurement)) == nil {
		t.Fatal("duplicate type")
	}
}

func TestInconsistent(t *testing.T) {
	good := mustRead(t, example(t, 100))
	k := series{"data_poisoning", "repeat"}
	z := slot{k, 0}
	for name, mutate := range map[string]func(*measurement){
		"receipt":         func(m *measurement) { m.Reported-- },
		"percentile":      func(m *measurement) { m.P95NS = m.P99NS + 1 },
		"negative":        func(m *measurement) { m.MedianNS = -1 },
		"clock":           func(m *measurement) { m.WallNS = 0 },
		"unknown state":   func(m *measurement) { m.RecordStates = "x" + m.RecordStates[1:] },
		"count":           func(m *measurement) { m.Flagged-- },
		"type":            func(m *measurement) { m.Types = map[string]int{"INFO/example": 992} },
		"scope":           func(m *measurement) { m.Scope = "receipt-only" },
		"different round": func(m *measurement) { m.RecordStates = "F" + m.RecordStates[1:32] + "." + m.RecordStates[33:] },
	} {
		t.Run(name, func(t *testing.T) {
			saved := good.trials[z]
			defer func() { good.trials[z] = saved }()
			m := saved
			mutate(&m)
			good.trials[z] = m
			if _, err := good.summarize(); err == nil {
				t.Fatal("accepted inconsistency")
			}
		})
	}
	for _, p := range []string{"repeat", "distinct"} {
		key := series{k.Module, p}
		c := good.cases[key]
		bad := c
		bad.WarningMissing++
		bad.UnexpectedFlags++
		good.cases[key] = bad
		if _, err := good.summarize(); err == nil {
			t.Fatal("offsetting errors", p)
		}
		good.cases[key] = c
	}
	// The total of 992 flags stays unchanged, yet one quiet position and
	// one warning position are both misclassified in every round.
	for i := range rounds {
		key := slot{k, i}
		m := good.trials[key]
		m.RecordStates = "F" + m.RecordStates[1:32] + "." + m.RecordStates[33:]
		good.trials[key] = m
	}
	if _, err := good.profile(k, "dataset_update"); err == nil {
		t.Fatal("offsetting position changes concealed by equal totals")
	}
	good = mustRead(t, example(t, 100))
	// Shared inputs must agree even on a notice, which doesn't affect flags.
	for i := range rounds {
		key := slot{k, i}
		m := good.trials[key]
		m.RecordStates = "I" + m.RecordStates[1:]
		m.Notices = 1
		m.Types["INFO/example"] = 1
		good.trials[key] = m
	}
	if _, err := good.summarize(); err == nil {
		t.Fatal("shared inputs disagree")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPrimaryOnly(t *testing.T) {
	r := mustRead(t, example(t, 100))
	s, err := r.summarize()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writeCSV(&b, s); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(rows) != 17 {
		t.Fatal(err)
	}
	for i, row := range rows[1:] {
		if row[19] != catalog[i].event || row[20] != r.digest || row[21] != "" {
			t.Fatal("incorrect provenance")
		}
	}
}

func TestCommand(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	primary, second := save("a", example(t, 100)), save("b", example(t, 200))
	bad := save("c", []byte("truncated"))
	for _, args := range [][]string{{primary, primary}, {"--confirm", primary, primary}, {"--confirm", bad, primary}, {"--format", "bad", primary}, {bad}} {
		var b bytes.Buffer
		if report(args, &b, io.Discard) == nil || b.Len() != 0 {
			t.Fatal("published partial results", args)
		}
	}
	for _, format := range []string{"table", "json", "csv"} {
		args := []string{"--format", format, "--confirm", second, primary}
		var b bytes.Buffer
		if err := report(args, &b, io.Discard); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "private example") {
			t.Fatal("exported private fields")
		}
		switch format {
		case "table":
			if !strings.Contains(b.String(), "0/25216") || !strings.Contains(b.String(), "0/992") {
				t.Fatal("table totals")
			}
		case "json":
			var result summary
			if json.Unmarshal(b.Bytes(), &result) != nil || result.Totals.Quiet != 25216 || result.ConfirmedSHA256 == "" {
				t.Fatal("wrong JSON")
			}
		case "csv":
			rows, err := csv.NewReader(&b).ReadAll()
			if err != nil || len(rows) != 17 || len(rows[0]) != 22 || rows[1][11] != "103" ||
				rows[1][18] != "synthetic" || rows[1][19] != "maintenance_note" || len(rows[1][20]) != 64 ||
				len(rows[1][21]) != 64 || rows[1][20] == rows[1][21] {
				t.Fatal("wrong CSV", err)
			}
		}
		if err := report(args, brokenWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("lost write error", err)
		}
	}
}

// A failed check must not create an output, and a successful report must
// leave both saved source runs intact even if a path is reused by mistake.
func TestSavedOutput(t *testing.T) {
	dir := t.TempDir()
	primary, second := filepath.Join(dir, "first.jsonl"), filepath.Join(dir, "second.jsonl")
	a, b := example(t, 100), example(t, 200)
	for name, data := range map[string][]byte{primary: a, second: b} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout bytes.Buffer
	save := func(format, path, other string) error {
		return report([]string{"--format", format, "--confirm", other, "--output", path, primary}, &stdout, io.Discard)
	}
	for _, path := range []string{primary, second} {
		if err := save("json", path, second); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	for name, data := range map[string][]byte{primary: a, second: b} {
		if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
			t.Fatal("input changed", err)
		}
	}
	for _, format := range []string{"json", "table", "csv"} {
		path := filepath.Join(dir, "output."+format)
		if err := save(format, path, primary); err == nil {
			t.Fatal("same source accepted")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed confirmation left output", err)
		}
		if err := save(format, path, second); err != nil {
			t.Fatal(err)
		}
		if err := save(format, path, second); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		if stdout.Len() != 0 {
			t.Fatal("file report leaked into stdout")
		}
		if err := save(format, "-", second); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, stdout.Bytes()) || len(got) == 0 {
			t.Fatal("saved and printed reports differ", err)
		}
		stdout.Reset()
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 5 {
		t.Fatal("unexpected staging file", entries, err)
	}
}
