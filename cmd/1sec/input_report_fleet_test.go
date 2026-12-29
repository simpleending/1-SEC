package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestInputFleetRosterAndClock(t *testing.T) {
	raw := sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock))
	input := fmt.Sprintf(`{"expected":["east","west","central"],"as_of":"2026-12-28T08:10:00Z","max_age":"10m","snapshots":[
 {"label":"East","snapshot":%s},
 {"label":"west","snapshot":%s},
 {"label":"temporary","snapshot":%s}]}`, raw,
		strings.ReplaceAll(raw, inputTestClock, "2026-12-28T07:59:59.999999999Z"),
		strings.ReplaceAll(raw, inputTestClock, "2026-12-28T08:15:00Z"))
	r, err := readInputReport(strings.NewReader(input), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if r.Missing != 1 || r.Unlisted != 1 || r.Expected != 3 || r.Received != 3 || r.Late != 1 || r.ClockUnknown != 1 || len(r.Engines) != 4 {
		t.Fatal("incorrect fleet totals")
	}
	for i, want := range []string{"within", "overdue", "clock_unknown", "missing"} {
		s := r.Engines[i]
		if s.Freshness != want || s.Roster == "unset" || (i == 2) != (s.Roster == "unlisted") {
			t.Fatal(s.Label, s.Freshness, s.Roster)
		}
		if i == 3 {
			if s.Unmeasured != 16 || s.Unknown != 1 || s.Sampled != 0 || s.SnapshotAge != "" || s.Label != "central" {
				t.Fatal(s)
			}
		} else if s.Unknown != 0 || s.Overdue != 0 {
			t.Fatal("receipt timing must use engine clock", s)
		}
	}
	for _, format := range []string{"table", "html", "csv", "json"} {
		var buf bytes.Buffer
		if err := writeInputReport(&buf, r, format); err != nil {
			t.Fatal(err)
		}
		for _, needle := range []string{"central", "missing", "overdue", "unlisted", "clock_unknown", "2026-12-28T08:10:00Z", "10m0s"} {
			if format == "html" && needle == "clock_unknown" {
				needle = "Snapshot age unknown"
			}
			if !strings.Contains(buf.String(), needle) {
				t.Fatal(format, needle)
			}
		}
	}
}

func TestInputFleetMissingAndInvalidLabels(t *testing.T) {
	valid := `{"expected":["east","west"],"snapshots":[]}`
	r, err := readInputReport(strings.NewReader(valid), nil)
	if err != nil || r.Missing != 2 || r.Received != 0 || r.Engines[0].ReviewCount() != 16 {
		t.Fatal(r, err)
	}
	for _, invalid := range []string{
		`{"expected":["East","east"],"snapshots":[]}`,
		`{"expected":["bad label"],"snapshots":[]}`,
		`{"expected":["east"],"snapshots":null}`,
		`{"expected":["east"],"as_of":"2026-12-28T08:10:00Z","snapshots":[]}`,
		`{"expected":["east"],"max_age":"5m","snapshots":[]}`,
		`{"expected":["east"],"as_of":"2026-12-28T08:10:00Z","max_age":"0s","snapshots":[]}`,
		`{"expected":["east"],"status":"running","snapshots":[]}`,
		`{"expected":["east"],"snapshots":[{}]}`,
		`{"expected":["east"],"snapshots":[],"unexpected":true}`,
	} {
		if _, err := readInputReport(strings.NewReader(invalid), nil); err == nil {
			t.Fatal(invalid)
		}
	}
}

func TestInputReportFilteredHTML(t *testing.T) {
	src := sampleRoster([]string{"api_fortress"}, strings.Replace(strings.Replace(sampleReceipt(inputTestClock), `"missing":1`, `"missing":0`, 1), `"reported":1`, `"reported":2`, 1))
	r, err := readInputReport(strings.NewReader(src), nil)
	if err != nil || r.Engines[0].ReviewCount() != 15 {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writeInputReport(&b, r, "html"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`class="routine"`, `for="review"`, `id="review"`, `#review:checked~section tr.routine`, `15 of 16 modules`, `id="jump-0" href="#engine-0"`, `id="engine-0"`} {
		if strings.Count(b.String(), s) != 1 {
			t.Error(s)
		}
	}
}

func BenchmarkInputReport(b *testing.B) {
	var names []string
	for _, mod := range allModules {
		names = append(names, mod.Name)
	}
	snapshot := sampleRoster(names, sampleReceipt(inputTestClock))
	for _, size := range []int{1, 32} {
		var rows []string
		for i := 0; i < size; i++ {
			rows = append(rows, fmt.Sprintf(`{"label":"lab-%02d","snapshot":%s}`, i, snapshot))
		}
		raw := "[" + strings.Join(rows, ",") + "]"
		for _, format := range []string{"json", "html"} {
			b.Run(fmt.Sprintf("%s/%d", format, size), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					r, err := readInputReport(strings.NewReader(raw), inputWindows{"api_fortress": time.Minute})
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

type countInputWrites struct {
	calls int
	fail  bool
}

func (w *countInputWrites) Write(data []byte) (int, error) {
	w.calls++
	if w.fail {
		return 0, io.ErrShortWrite
	}
	return len(data), nil
}

func TestInputReportBoundedWrites(t *testing.T) {
	r, err := readInputReport(strings.NewReader(sampleRoster([]string{"network_guardian"}, sampleReceipt(inputTestClock))), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"table", "html", "json", "csv"} {
		t.Run(kind, func(t *testing.T) {
			w := &countInputWrites{}
			if err := writeInputReport(w, r, kind); err != nil {
				t.Fatal(err)
			}
			if w.calls < 1 || w.calls > 2 {
				t.Errorf("one snapshot took %d writes", w.calls)
			}
			w.fail = true
			if err := writeInputReport(w, r, kind); err == nil {
				t.Error("lost write failure")
			}
		})
	}
}
