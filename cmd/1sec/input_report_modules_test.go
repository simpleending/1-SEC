package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestInputReportByModule(t *testing.T) {
	const name = "api_fortress"
	earlier := inputEntry("EAST", inputTestClock, inputTestClock, name)
	current := inputEntry("east", nextStamp, inputTestClock, name)
	empty := fmt.Sprintf(`{"label":"quiet","snapshot":%s}`, sampleRoster([]string{name}, `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`))
	off := strings.Replace(inputEntry("west", inputTestClock, inputTestClock, name), `"enabled":true`, `"enabled":false`, 1)
	extra := inputEntry("extra", inputTestClock, inputTestClock, name)
	raw := inputPair(`"east","quiet","west","absent"`, earlier, strings.Join([]string{current, empty, off, extra}, ","))
	r, err := readInputReport(strings.NewReader(raw), inputWindows{name: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if r.Unlisted != 1 || r.Missing != 1 || r.Comparison.Compared != 1 {
		t.Fatal("unexpected roster")
	}
	rows := r.ByModule()
	if len(rows) != len(allModules) {
		t.Fatal("missing modules")
	}
	for i, m := range rows {
		if m.Module != allModules[i].Name || len(m.Sampled)+len(m.Empty)+len(m.Off)+len(m.Unmeasured) != len(r.Engines) {
			t.Fatal(m)
		}
		if m.Module == name {
			if strings.Join(m.Sampled, ", ") != "east, extra" ||
				strings.Join(m.WithGaps, ", ") != "east, extra" ||
				strings.Join(m.Empty, ", ") != "quiet" ||
				strings.Join(m.Off, ", ") != "west" ||
				strings.Join(m.Unmeasured, ", ") != "absent" ||
				strings.Join(m.Overdue, ", ") != "east" ||
				strings.Join(m.Unknown, ", ") != "quiet, west, absent" ||
				strings.Join(m.Changed, ", ") != "east" || m.Limit != "1m0s" {
				t.Fatalf("unexpected counts %+v", m)
			}
		} else if m.Limit != "" || len(m.Unknown)+len(m.Overdue)+len(m.Changed) != 0 || len(m.Unmeasured) != 5 {
			t.Fatal(m)
		}
	}
	var b bytes.Buffer
	if err = writeInputReport(&b, r, "html"); err != nil {
		t.Fatal(err)
	}
	h := b.String()
	for _, s := range []string{"Compare by module", "16 modules across 5 engines",
		"<dt>With gaps <b>2</b></dt><dd><ul><li>east</li><li>extra</li></ul></dd>",
		"<dt>Changed <b>1</b></dt><dd><ul><li>east</li></ul></dd>",
		"<dt>Timing unknown <b>3</b></dt><dd><ul><li>quiet</li><li>west</li><li>absent</li></ul></dd>", "<small>Changed</small>1 / 1", "<small>Changed</small>0 / 1"} {
		if !strings.Contains(h, s) {
			t.Error(s)
		}
	}
	if strings.Contains(h, "private-") || strings.Contains(h, "<script") || strings.Count(h, `class="breakdown"`) != len(allModules) {
		t.Fatal("invalid by-module projection")
	}
}

func TestInputReportByModuleScope(t *testing.T) {
	for _, tc := range []struct {
		name, raw        string
		engines, modules int
		paired           bool
	}{
		{"one", sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock)), 1, 0, false},
		{"no comparison", `{"expected":["a","b"],"snapshots":[]}`, 2, len(allModules), false},
		{"no usable pairs", inputPair(`"a","b"`, "", ""), 2, len(allModules), true},
		{"full", fullInputPair(32), 32, len(allModules), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := inputWindows{}
			if tc.name == "full" {
				for _, m := range allModules {
					limits[m.Name] = time.Minute
				}
			}
			r, err := readInputReport(strings.NewReader(tc.raw), limits)
			if err != nil {
				t.Fatal(err)
			}
			rows := r.ByModule()
			if len(r.Engines) != tc.engines || len(rows) != tc.modules {
				t.Fatal("wrong scope")
			}
			var b bytes.Buffer
			if err = writeInputReport(&b, r, "html"); err != nil {
				t.Fatal(err)
			}
			h := b.String()
			changed := 0
			if tc.paired {
				changed = tc.modules
			}
			if strings.Count(h, "<small>Changed</small>") != changed || strings.Contains(h, "Compare by module") != (tc.modules > 0) {
				t.Fatal("unavailable grouping")
			}
			if tc.name == "no usable pairs" && strings.Count(h, "<small>Changed</small>No pairs") != tc.modules {
				t.Fatal("unavailable comparison rendered as zero")
			}
			for _, m := range rows {
				if tc.name == "full" {
					for _, labels := range []engineLabels{m.Sampled, m.WithGaps, m.Overdue, m.Changed} {
						if len(labels) != 32 || labels[0] != "engine-00" || labels[31] != "engine-31" {
							t.Fatal(m)
						}
					}
				} else if len(m.Unmeasured) != tc.engines || m.Limit != "" || len(m.Changed) > 0 {
					t.Fatal(m)
				}
			}
		})
	}
}
