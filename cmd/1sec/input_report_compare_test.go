package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

const (
	priorAt   = "2026-12-28T08:05:00Z"
	currentAt = "2026-12-28T08:15:00Z"
	nextStamp = "2026-12-28T08:10:00Z"
)

func inputPair(expected, before, after string) string {
	return fmt.Sprintf(`{"expected":[%s],"as_of":"%s","max_age":"5m","previous":{"as_of":"%s","snapshots":[%s]},"snapshots":[%s]}`, expected, currentAt, priorAt, before, after)
}

func inputEntry(label, stamp, receipt string, names ...string) string {
	raw := sampleRoster(names, sampleReceipt(receipt))
	raw = strings.Replace(raw, `"timestamp":"`+inputTestClock+`"`, `"timestamp":"`+stamp+`"`, 1)
	return fmt.Sprintf(`{"label":%q,"snapshot":%s}`, label, raw)
}

func TestInputCompareFleet(t *testing.T) {
	a := func(label string) string {
		return inputEntry(label, inputTestClock, inputTestClock, "api_fortress", "runtime_watcher")
	}
	b := func(label string) string {
		return inputEntry(label, nextStamp, inputTestClock, "runtime_watcher", "api_fortress")
	}
	body := inputPair(`"east","west","lab","remote","quiet"`, strings.Join([]string{a("west"), a("EAST"), a("old-extra"), a("quiet")}, ","), strings.Join([]string{b("lab"), b("east"), b("extra"), a("quiet")}, ","))
	r, err := readInputReport(strings.NewReader(body), inputWindows{"api_fortress": 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Comparison
	if c == nil || c.PreviousAsOf != priorAt || c.Compared != 1 || c.NewlyOverdue != 1 || c.BackWithin != 0 || c.Changed != 1 || c.NewlyMissing != 1 || c.NowReceived != 1 || c.StillMissing != 1 || c.Unordered != 1 || c.PreviousUnlisted != 1 || r.Missing != 2 || r.Received != 4 || r.Unlisted != 1 {
		t.Fatalf("comparison %#v, current %d %d %d", c, r.Missing, r.Received, r.Unlisted)
	}
	want := map[string]string{"east": "compared", "west": "newly_missing", "lab": "now_received", "remote": "still_missing", "quiet": "same_time"}
	for _, s := range r.Engines {
		if s.Roster == "unlisted" {
			if s.Comparison != nil {
				t.Fatal("paired an unlisted engine")
			}
			continue
		}
		p := s.Comparison
		if p == nil || p.Status != want[s.Label] || (p.Status == "compared") != (p.Changed != nil) {
			t.Fatal(s.Label, p)
		}
		delete(want, s.Label)
		if s.Label == "quiet" && (p.PreviousTiming != "within" || s.Freshness != "overdue") {
			t.Fatal("repeated snapshot must still age")
		}
		for _, m := range s.Modules {
			if s.Label == "east" && m.Module == "api_fortress" {
				if p.Changed == nil || *p.Changed != 1 || m.Previous == nil || m.Previous.State != "reported" || m.Previous.Timing != "within" || m.Timing != "overdue" {
					t.Fatal(m)
				}
			} else if m.Previous != nil {
				t.Fatal("invented module change", s.Label, m.Module)
			}
		}
	}
	if len(want) > 0 {
		t.Fatal(want)
	}
	for _, format := range []string{"json", "csv", "table", "html"} {
		var b bytes.Buffer
		if err := writeInputReport(&b, r, format); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		if strings.Contains(out, "private-") || strings.Contains(out, "old-extra") || !strings.Contains(out, priorAt) {
			t.Fatal(format, "missing clock or unrelated data")
		}
		if format == "json" || format == "csv" {
			for _, v := range []string{"compared", "newly_missing", "now_received", "same_time", "still_missing"} {
				if !strings.Contains(out, v) {
					t.Fatal(format, v)
				}
			}
		} else {
			for _, v := range []string{"Newly missing", "Now received", "Same snapshot time", "Still missing", "Previously reported / within"} {
				if !strings.Contains(out, v) {
					t.Fatal(format, v)
				}
			}
		}
		if format == "csv" {
			rows, err := csv.NewReader(&b).ReadAll()
			if err != nil || len(rows) != 97 {
				t.Fatal(err, len(rows))
			}
			n := len(rows[0])
			if rows[0][n-1] != "previous_timing" || n != 23 {
				t.Fatal(rows[0])
			}
			var changes int
			for _, row := range rows[1:] {
				if row[n-1] != "" {
					changes++
					if row[0] != "east" || row[2] != "api_fortress" || row[n-1] != "within" || row[6] != "overdue" {
						t.Fatal(row)
					}
				}
			}
			if changes != 1 {
				t.Fatal(changes)
			}
		}
		if format == "html" && (!strings.Contains(out, `id="changes"`) || strings.Count(out, `class="changed"`) != 1 || strings.Contains(out, "<script")) {
			t.Fatal("changes filter")
		}
	}
}

// The two snapshot clocks, not slice order or the export clocks, establish
// whether there are two distinct observations.
func TestInputCompareClocks(t *testing.T) {
	for _, tc := range []struct{ label, old, now, want string }{

		{"old future", "2026-12-28T08:05:00.000000001Z", nextStamp, "clock_unknown"},
		{"current future", inputTestClock, "2026-12-28T08:15:00.000000001Z", "clock_unknown"},
		{"equal across offsets", inputTestClock, "2026-12-28T09:00:00+01:00", "same_time"},
		{"reversed", inputTestClock, "2026-12-28T07:59:59.999999999Z", "out_of_order"},
		{"one nanosecond", inputTestClock, "2026-12-28T08:00:00.000000001Z", "compared"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			body := inputPair(`"lab"`, inputEntry("lab", tc.old, inputTestClock, "api_fortress"), inputEntry("lab", tc.now, tc.now, "cloud_posture"))
			r, err := readInputReport(strings.NewReader(body), nil)
			if err != nil {
				t.Fatal(err)
			}
			c := r.Comparison
			if r.Engines[0].Comparison.Status != tc.want || c.Compared+c.Unordered != 1 {
				t.Fatal(c, r.Engines[0].Comparison)
			}
			if tc.want == "compared" {
				if c.Changed != 2 || c.Compared != 1 {
					t.Fatal(c)
				}
			} else if c.Changed != 0 || c.Compared != 0 {
				t.Fatal("compared across invalid clock", c)
			}
		})
	}
}

func TestInputCompareTransitions(t *testing.T) {
	a := inputEntry("demo", inputTestClock, "2026-12-28T07:54:59.999999999Z", "api_fortress", "runtime_watcher", "cloud_posture")
	b := inputEntry("demo", nextStamp, "2026-12-28T08:05:00Z", "cloud_posture", "api_fortress", "runtime_watcher")
	b = strings.NewReplacer(`"missing":1`, `"missing":0`, `"reported":1`, `"reported":2`).Replace(b)
	a = strings.Replace(a, `"name":"runtime_watcher","enabled":true`, `"name":"runtime_watcher","enabled":false`, 1)
	w := inputWindows{"api_fortress": 5 * time.Minute}
	r, err := readInputReport(strings.NewReader(inputPair(`"demo"`, a, b)), w)
	if err != nil {
		t.Fatal(err)
	}
	s := r.Engines[0]
	if s.ReviewCount() != 15 || s.Comparison.Changed == nil || *s.Comparison.Changed != 2 || r.Comparison.Changed != 2 || s.WithGaps != 0 {
		t.Fatal(s)
	}
	for i, row := range s.Prioritized() {
		if i < 2 && (row.Previous == nil || row.Advice != "") {
			t.Fatal("hid a change without current advice", row)
		}
		switch row.Module {
		case "api_fortress":
			if row.Previous == nil || row.Previous.Timing != "overdue" || row.Timing != "within" {
				t.Fatal(row)
			}
		case "runtime_watcher":
			if row.Previous == nil || row.Previous.State != "off" || row.State != "reported" {
				t.Fatal(row)
			}
		case "cloud_posture":
			if row.Previous != nil {
				t.Fatal("old gaps or a changing age alone must not imply a transition", row)
			}
		}
	}
}

func TestInputCompareSnapshotWithinAgain(t *testing.T) {
	a := inputEntry("demo", "2026-12-28T07:59:59Z", "2026-12-28T07:59:59Z", "api_fortress")
	b := inputEntry("demo", nextStamp, nextStamp, "api_fortress")
	r, err := readInputReport(strings.NewReader(inputPair(`"demo"`, a, b)), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Engines[0].Comparison
	if r.Comparison.BackWithin != 1 || r.Comparison.NewlyOverdue != 0 || p.Changed == nil || *p.Changed != 0 {
		t.Fatal(r.Comparison, p)
	}
}

func TestInputCompareInvalid(t *testing.T) {
	item := inputEntry("a", inputTestClock, inputTestClock, "api_fortress")
	for i, body := range []string{
		inputPair(`"a"`, item+","+item, ""),
		inputPair(`"a"`, inputEntry("a", "", inputTestClock, "api_fortress"), ""),
		inputPair(`"a"`, strings.Replace(item, `"enabled":true`, `"enabled":true,"Enabled":true`, 1), ""),
		inputPair(`"a"`, strings.Replace(item, `"modules_total":1`, `"modules_total":2`, 1), ""),
		inputPair(`"a"`, strings.Replace(item, `"a"`, `"not a label"`, 1), ""),
		inputPair(`"a"`, strings.Replace(item, "private-content", strings.Repeat("x", operatorStatusLimit), 1), ""),
		strings.Replace(inputPair(`"a"`, "", ""), priorAt, "2026-12-28T09:15:00+01:00", 1),
		strings.Replace(inputPair(`"a"`, "", ""), priorAt, "2026-12-28T08:15:00.000000001Z", 1),
		strings.Replace(inputPair(`"a"`, "", ""), priorAt, "later", 1),
		strings.Replace(inputPair(`"a"`, "", ""), `"as_of":"`+currentAt+`","max_age":"5m",`, "", 1),
		strings.Replace(inputPair(`"a"`, "", ""), `"previous":{`, `"previous":{"max_age":"1s",`, 1),
		strings.Replace(inputPair(`"a"`, "", ""), `"previous":{`, `"previous":{"previous":{},`, 1),
		strings.Replace(inputPair(`"a"`, "", ""), `"previous":{`, `"previous":{"expected":["a"],`, 1),
		strings.Replace(inputPair(`"a"`, "", ""), `"snapshots":[]`, `"snapshots":null`, 1),
		`{"expected":["a"],"snapshots":[],"previous":null}`,
	} {
		if _, err := readInputReport(strings.NewReader(body), nil); err == nil || strings.Contains(err.Error(), "private-") {
			t.Fatal(i, err)
		}
	}
}

func fullInputPair(size int) string {
	var labels, prior, current, names []string
	for _, m := range allModules {
		names = append(names, m.Name)
	}
	for i := 0; i < size; i++ {
		label := fmt.Sprintf("engine-%02d", i)
		labels = append(labels, fmt.Sprintf("%q", label))
		prior = append(prior, inputEntry(label, inputTestClock, inputTestClock, names...))
		current = append(current, inputEntry(label, nextStamp, inputTestClock, names...))
	}
	return inputPair(strings.Join(labels, ","), strings.Join(prior, ","), strings.Join(current, ","))
}

func TestInputCompareAllModules(t *testing.T) {
	windows := inputWindows{}
	for _, m := range allModules {
		windows[m.Name] = time.Minute
	}
	r, err := readInputReport(strings.NewReader(fullInputPair(32)), windows)
	if err != nil || r.Comparison.Compared != 32 || r.Comparison.Changed != 512 {
		t.Fatal(r.Comparison, err)
	}
	for _, s := range r.Engines {
		if s.ReviewCount() != 16 || s.Comparison.Changed == nil || *s.Comparison.Changed != 16 {
			t.Fatal(s.Label)
		}
	}
	if _, err := readInputReport(strings.NewReader(fullInputPair(33)), windows); err == nil {
		t.Fatal("accepted extra engine")
	}
	var b bytes.Buffer
	if err := writeInputReport(&b, r, "html"); err != nil || strings.Count(b.String(), `class="changed"`) != 512 {
		t.Fatal(err)
	}
}

func BenchmarkInputComparison(b *testing.B) {
	for _, size := range []int{1, 32} {
		raw := fullInputPair(size)
		windows := inputWindows{"api_fortress": time.Minute}
		for _, format := range []string{"json", "html"} {
			b.Run(fmt.Sprintf("%s/%d", format, size), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					r, err := readInputReport(strings.NewReader(raw), windows)
					if err != nil {
						b.Fatal(err)
					}
					if err := writeInputReport(io.Discard, r, format); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
