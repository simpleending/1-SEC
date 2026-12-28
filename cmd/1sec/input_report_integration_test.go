package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInputReportStates(t *testing.T) {
	empty := `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`
	for _, tc := range []struct{ name, body, state, timing string }{
		{"empty", sampleRoster([]string{"api_fortress"}, empty), "empty", "unknown"},
		{"off", strings.Replace(sampleRoster([]string{"api_fortress"}, "null"), "true,\"description\"", "false,\"description\"", 1), "off", "unknown"},
		{"absent", sampleRoster([]string{"another"}, "null"), "absent", "unknown"},
		{"future", sampleRoster([]string{"api_fortress"}, sampleReceipt("2026-12-29T08:00:00Z")), "unknown", "unknown"},
		{"duplicate", sampleRoster([]string{"api_fortress", "api_fortress"}, sampleReceipt(inputTestClock)), "ambiguous", "unknown"},
		{"unknown", sampleRoster([]string{"api_fortress"}, "null"), "unknown", "unknown"},
		{"inconsistent", sampleRoster([]string{"api_fortress"}, strings.Replace(sampleReceipt(inputTestClock), `"missing":1`, `"missing":2`, 1)), "unknown", "unknown"},
		{"timely gap", sampleRoster([]string{"api_fortress"}, strings.Replace(sampleReceipt(inputTestClock), `"last":"reported"`, `"last":"missing"`, 1)), "missing", "within"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := readInputReport(strings.NewReader(tc.body), inputWindows{"api_fortress": time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			s := report.Engines[0]
			if s.Sampled+s.Empty+s.Off+s.Unmeasured != len(allModules) || s.Expected != 1 || s.WithGaps > s.Sampled {
				t.Fatal(s)
			}
			for _, row := range s.Modules {
				if row.Module != "api_fortress" {
					continue
				}
				if row.State != tc.state || row.Timing != tc.timing || row.Advice == "" {
					t.Fatal(row)
				}
				if row.State == "missing" && (s.WithGaps != 1 || s.Sampled != 1 || row.Age != "0s") {
					t.Fatal(row)
				}
				if row.Timing == "unknown" && (s.Unknown != 1 || row.Age != "") {
					t.Fatal(row)
				}
			}
		})
	}
}

func TestInputDashboardWindow(t *testing.T) {
	var f monitorFrame
	if err := json.Unmarshal([]byte(sampleRoster([]string{"api_fortress"}, sampleReceipt("2026-12-28T07:59:00Z"))), &f.status); err != nil {
		t.Fatal(err)
	}
	opt := monitorOptions{once: true}
	if strings.Contains(f.render(100, 30, opt), "Receipt timing") {
		t.Fatal("default view changed")
	}
	opt.windows = inputWindows{"api_fortress": time.Second, "cloud_posture": time.Hour}
	for _, width := range []int{33, 42, 58, 80, 120} {
		out := f.render(width, 30, opt)
		if !strings.Contains(out, "overdue 1 | unknown 1") && !strings.Contains(out, "1 overdue | 1 unknown") {
			t.Fatal(out)
		}
		if !strings.Contains(out, "api_fortress") || !strings.Contains(out, "cloud_posture") {
			t.Fatal(out)
		}
		for _, line := range strings.Split(out, "\n") {
			if len([]rune(line)) >= width {
				t.Fatal(width, line)
			}
		}
	}
	f.failure = "unavailable"
	if strings.Contains(f.render(80, 30, opt), "overdue") {
		t.Fatal("no timing claims on failure")
	}
}

func TestInputFleetLimits(t *testing.T) {
	data := sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock))
	rows := make([]string, maxInputEngines+1)
	for i := range rows {
		rows[i] = fmt.Sprintf(`{"label":"lab-%02d","snapshot":%s}`, i, data)
	}
	for _, count := range []int{1, 32, 33} {
		r, err := readInputReport(strings.NewReader("["+strings.Join(rows[:count], ",")+"]"), nil)
		if count > 32 {
			if err == nil {
				t.Fatal("expected limit")
			}
			continue
		}
		if err != nil || len(r.Engines) != count {
			t.Fatal(err)
		}
		var html bytes.Buffer
		if err := writeInputReport(&html, r, "html"); err != nil {
			t.Fatal(err)
		}
		if strings.Count(html.String(), `scope="row"`) != count*len(allModules) || !strings.Contains(html.String(), "No receipt limits set") {
			t.Fatal(count)
		}
	}
}

// Run only the offline report path. Its input and output are synthetic
// and the subprocess has no engine, profile or authentication material.
func TestInputOfflineStatus(t *testing.T) {
	if os.Getenv("ONESEC_TEST_INPUT_REPORT") == "fixture" {
		for i, s := range os.Args {
			if s == "--" {
				cmdStatus(append([]string{"--inputs-stdin"}, os.Args[i+1:]...))
				os.Exit(0)
			}
		}
		os.Exit(2)
	}
	dir := t.TempDir()
	run := func(doc string, args ...string) ([]byte, error) {
		command := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestInputOfflineStatus$", "--"}, args...)...)
		command.Dir = dir
		command.Env = []string{"ONESEC_TEST_INPUT_REPORT=fixture", "NO_COLOR=1", "HOME=" + dir, "USERPROFILE=" + dir}
		command.Stdin = strings.NewReader(doc)
		return command.CombinedOutput()
	}
	data := sampleRoster([]string{"api_fortress"}, sampleReceipt("2026-12-28T07:57:00Z"))
	out, err := run(data, "--expect-input", "api_fortress=1m", "--json")
	var r inputReport
	if err != nil || json.Unmarshal(out, &r) != nil || len(r.Engines) != 1 || r.Engines[0].Overdue != 1 {
		t.Fatalf("%s %v", out, err)
	}
	var counts inputCounts
	out, err = run(data, "--by-module", "--expect-input", "api_fortress=1m", "--json")
	if err != nil || json.Unmarshal(out, &counts) != nil || counts.Engines != 1 || len(counts.Modules) != len(allModules) || bytes.Contains(out, []byte(`"label"`)) {
		t.Fatalf("counts output %s %v", out, err)
	}
	for _, tc := range []struct{ format, marker string }{
		{"html", "Counts only"}, {"csv", "module,engines,received,"}, {"table", "Ordered snapshot pairs"},
	} {
		out, err = run(fullInputPair(2), "--by-module", "--format="+tc.format)
		if err != nil || !bytes.Contains(out, []byte(tc.marker)) || bytes.Contains(out, []byte("engine-")) {
			t.Fatalf("counts %s, error %v", tc.format, err)
		}
	}
	path := filepath.Join(dir, "coverage.html")
	if out, err = run(data, "--format=html", "--output", path); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	before, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(before, []byte("<!doctype html>")) {
		t.Fatal(err)
	}
	// A valid second export must leave the first one intact, including
	// when the second request uses a different projection or file format.
	for _, args := range [][]string{
		{"--format=csv", "--output", path},
		{"--by-module", "--json", "--output", path},
	} {
		msg, err := run(data, args...)
		if err == nil || !bytes.Contains(msg, []byte("already exists")) {
			t.Fatalf("expected a new-file error, got %v %s", err, msg)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
			t.Fatal("valid second export replaced the first one")
		}
	}
	// Compare each named export with the same report written to a stream.
	for _, name := range []string{"csv", "json", "table", "html"} {
		for _, countsOnly := range []bool{false, true} {
			args := []string{"--format", name}
			base := "detail."
			if countsOnly {
				args = append(args, "--by-module")
				base = "counts."
			}
			result := filepath.Join(dir, base+name)
			if got, err := run(data, append(args, "--output", result)...); err != nil || len(got) != 0 {
				t.Fatalf("%s: %s %v", result, got, err)
			}
			want, err := run(data, append(args, "--output", "-")...)
			if err != nil || len(want) == 0 {
				t.Fatal(name, err)
			}
			if got, err := os.ReadFile(result); err != nil || !bytes.Equal(got, want) {
				t.Fatal("file and stream differ", name, countsOnly, err)
			}
		}
	}
	for _, args := range [][]string{
		{"--by-module", "--profile", "ignored", "--output", path},
		{"--by-module", "--format", "bad", "--output", path},
		{"--host", "ignored"}, {"--profile", "ignored"}, {"--expect-input", "bad=1m"}, {"--format", "bad"}, {"--expect-input", "api_fortress=2m", "--expect-input", "api_fortress=1m"}} {
		if _, err := run(data, args...); err == nil {
			t.Fatal(args)
		}
	}
	if _, err := run("[]", "--output", path); err == nil {
		t.Fatal("empty list accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid input altered output")
	}
}
