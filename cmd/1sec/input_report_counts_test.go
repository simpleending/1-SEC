package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestInputReportCounts(t *testing.T) {
	const module = "api_fortress"
	before := inputEntry("SecretEast", inputTestClock, inputTestClock, module)
	after := inputEntry("SecretEast", nextStamp, inputTestClock, module)
	extra := inputEntry("SecretExtra", inputTestClock, inputTestClock, module)
	stable := inputEntry("SecretStable", inputTestClock, inputTestClock, module)
	unordered := inputPair(`"SecretEast"`, before, before)
	cases := []struct {
		name, raw                                                                      string
		engines, received                                                              int
		missing, unlisted, compared, sampled, gaps, empty, off, unknown, late, changed string
	}{
		{"single", sampleRoster([]string{module}, sampleReceipt(inputTestClock)), 1, 1, "", "", "", "1", "1", "0", "0", "0", "0", ""},
		{"no limit", sampleRoster([]string{module}, sampleReceipt(inputTestClock)), 1, 1, "", "", "", "1", "1", "0", "0", "", "", ""},
		{"missing", `{"expected":["SecretWest"],"snapshots":[]}`, 1, 0, "1", "0", "", "0", "0", "0", "0", "1", "0", ""},
		{"no pairs", unordered, 1, 1, "0", "0", "0", "1", "1", "0", "0", "0", "0", ""},
		{"measured zero", inputPair(`"SecretEast"`, before, inputEntry("SecretEast", nextStamp, nextStamp, module)), 1, 1, "0", "0", "1", "1", "1", "0", "0", "0", "0", "0"},
		{"partial", inputPair(`"SecretEast","SecretWest","SecretStable"`, before+","+stable, after+","+extra+","+stable), 4, 3, "1", "1", "1", "3", "3", "0", "0", "1", "1", "1"},
		{"empty", sampleRoster([]string{module}, `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`), 1, 1, "", "", "", "0", "0", "1", "0", "1", "0", ""},
		{"off", strings.Replace(sampleRoster([]string{module}, "null"), `"enabled":true`, `"enabled":false`, 1), 1, 1, "", "", "", "0", "0", "0", "1", "1", "0", ""},
		{"maximum", fullInputPair(maxInputEngines), 32, 32, "0", "0", "32", "32", "32", "0", "0", "0", "32", "32"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			windows := inputWindows{module: time.Minute}
			limit := "1m0s"
			if tc.name == "no limit" {
				windows = nil
				limit = ""
			}
			r, err := readInputReport(strings.NewReader(tc.raw), windows)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{module, fmt.Sprint(tc.engines), fmt.Sprint(tc.received), tc.missing, tc.unlisted, tc.sampled, tc.gaps, tc.empty, tc.off, "0", limit, tc.late, tc.unknown, tc.compared, tc.changed}
			if tc.name == "partial" || tc.name == "missing" {
				want[9] = "1"
			}
			var jsonResult inputCounts
			for _, format := range []string{"json", "csv", "table", "html"} {
				var b bytes.Buffer
				if err := writeModuleCounts(&b, r, format); err != nil {
					t.Fatal(err)
				}
				str := b.String()
				for _, bad := range []string{"Secret", "engine-00", "engine-31", "private-", inputTestClock, nextStamp, priorAt, currentAt, "<script", "http:", "https:"} {
					if strings.Contains(str, bad) {
						t.Fatal(format, bad)
					}
				}
				for _, m := range allModules {
					if strings.Count(str, m.Name) != 1 {
						t.Fatal(format, m.Name)
					}
				}
				switch format {
				case "json":
					if err := json.Unmarshal(b.Bytes(), &jsonResult); err != nil || len(jsonResult.Modules) != len(allModules) {
						t.Fatal(err, str)
					}
					if jsonResult.Engines != tc.engines || jsonResult.Received != tc.received || countText(jsonResult.Missing, "") != tc.missing || countText(jsonResult.Unlisted, "") != tc.unlisted || countText(jsonResult.Compared, "") != tc.compared {
						t.Fatal("scope", str)
					}
					for i, m := range jsonResult.Modules {
						if m.Module != allModules[i].Name || m.Sampled+m.Empty+m.Off+m.Unmeasured != tc.engines || m.WithGaps > m.Sampled {
							t.Fatal(m)
						}
						if m.Module == module && (countText(m.Changed, "") != tc.changed || countText(m.Overdue, "") != tc.late || countText(m.Unknown, "") != tc.unknown) {
							t.Fatal(m)
						}
					}
				case "csv":
					rows, err := csv.NewReader(&b).ReadAll()
					if err != nil || len(rows) != len(allModules)+1 || len(rows[0]) != len(want) {
						t.Fatal(err, str)
					}
					for i, row := range rows[1:] {
						if row[0] != allModules[i].Name {
							t.Fatal(row)
						}
						if row[0] == module && strings.Join(row, "|") != strings.Join(want, "|") {
							t.Fatalf("got %q want %q", row, want)
						}
					}
				case "table":
					for _, line := range strings.Split(str, "\n") {
						if len(line) > 79 {
							t.Fatal(line)
						}
						if strings.HasPrefix(line, module+" ") {
							cols := strings.Fields(line)
							if len(cols) != 9 {
								t.Fatal(line)
							}
							for i, j := range []int{0, 5, 6, 7, 8, 9, 11, 12, 14} {
								value := want[j]
								if value == "" {
									value = "-"
								}
								if cols[i] != value {
									t.Fatal(line, value)
								}
							}
						}
					}
				case "html":
					if strings.Count(str, `scope="row"`) != len(allModules) || strings.Contains(str, "<details") || !strings.Contains(str, "Counts only") {
						t.Fatal("wrong HTML scope")
					}
					checkSavedBrand(t, str)
					for _, cue := range []string{"@media screen and (forced-colors:active)", ".legend .gap{background:linear-gradient(CanvasText", ".bar rect+rect{fill:Canvas;clip-path:inset(25% 0)}"} {
						if !strings.Contains(str, cue) {
							t.Fatalf("missing high-contrast count cue %q", cue)
						}
					}
				}
			}
		})
	}
}

type countsFailure struct{ err error }

func (w countsFailure) Write([]byte) (int, error) { return 0, w.err }

func TestInputReportCountsWriterFailure(t *testing.T) {
	r, err := readInputReport(strings.NewReader(fullInputPair(32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("synthetic write failure")
	for _, format := range []string{"json", "csv", "html", "table"} {
		if err := writeModuleCounts(countsFailure{failure}, r, format); !errors.Is(err, failure) {
			t.Fatal(format, err)
		}
	}
}

func TestInputReportCountsIndependentOfNamesAndDates(t *testing.T) {
	original := fullInputPair(2)
	renamed := strings.NewReplacer("engine-", "other-site-", "2026-12-28", "2026-12-27").Replace(original)
	if !strings.Contains(renamed, "other-site-") || !strings.Contains(renamed, "2026-12-27") {
		t.Fatal("fixture did not change")
	}
	read := func(s string) inputReport {
		t.Helper()
		r, err := readInputReport(strings.NewReader(s), inputWindows{"api_fortress": time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before, after := read(original), read(renamed)
	for _, format := range []string{"json", "csv", "html", "table"} {
		var a, b bytes.Buffer
		if err := writeModuleCounts(&a, before, format); err != nil {
			t.Fatal(err)
		}
		if err := writeModuleCounts(&b, after, format); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a.Bytes(), b.Bytes()) {
			t.Fatal(format, "output depends on engine identity or absolute dates")
		}
	}
}
