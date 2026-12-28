package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// Time only the export step. BenchmarkInputComparison includes parsing.
func BenchmarkInputExport(b *testing.B) {
	for _, size := range []int{1, maxInputEngines} {
		raw := fullInputPair(size)
		windows := inputWindows{"api_fortress": time.Minute}
		r, err := readInputReport(strings.NewReader(raw), windows)
		if err != nil {
			b.Fatal(err)
		}
		for _, tc := range []struct {
			name, format string
			write        func(io.Writer, inputReport, string) error
		}{
			{"detail", "csv", writeInputReport},
			{"counts", "csv", writeModuleCounts},
			{"counts", "json", writeModuleCounts},
		} {
			b.Run(fmt.Sprintf("%s/%s/%d", tc.name, tc.format, size), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if err := tc.write(io.Discard, r, tc.format); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// Compare the counts projection against the detailed breakdown with a mix
// of present, off, empty, unmeasured, late and unchanged rows in every column.
func TestInputReportExportTotals(t *testing.T) {
	r, err := readInputReport(strings.NewReader(fullInputPair(maxInputEngines)), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range r.Engines {
		for j := range s.Modules {
			m := &s.Modules[j]
			switch (i + j) % 5 {
			case 0:
				m.State, m.Samples, m.Gaps = "off", nil, nil
			case 1:
				m.State, m.Samples, m.Gaps = "empty", new(uint64), nil
			case 2:
				m.State, m.Samples, m.Gaps = "unknown", nil, nil
			case 3:
				m.Gaps = new(uint64)
			}
			if m.Limit != "" && m.Gaps == nil {
				m.Timing = "unknown"
			}
			if i%2 == 0 {
				m.Previous = nil
			}
		}
	}
	detail, counts := r.ByModule(), r.counts()
	if len(detail) != len(allModules) || len(counts.Modules) != len(detail) {
		t.Fatal("wrong module count")
	}
	for i, m := range counts.Modules {
		g := detail[i]
		if m.Module != g.Module || m.Limit != g.Limit || m.Sampled != len(g.Sampled) || m.WithGaps != len(g.WithGaps) ||
			m.Off != len(g.Off) || m.Unmeasured != len(g.Unmeasured) || m.Empty != len(g.Empty) ||
			m.Changed == nil || *m.Changed != len(g.Changed) {
			t.Fatalf("inconsistent totals for %s", m.Module)
		}
		if g.Limit == "" {
			if m.Overdue != nil || m.Unknown != nil {
				t.Fatal("invented timing", m.Module)
			}
		} else if m.Overdue == nil || *m.Overdue != len(g.Overdue) || m.Unknown == nil || *m.Unknown != len(g.Unknown) {
			t.Fatal("inconsistent timing", m.Module)
		}
	}
}

type interruptedExport struct {
	calls int
	err   error
}

func (w *interruptedExport) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > 1 {
		return 0, w.err
	}
	return len(p), nil
}

func TestInputReportExportCSV(t *testing.T) {
	r, err := readInputReport(strings.NewReader(fullInputPair(maxInputEngines)), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise CSV quoting, empty cells and spreadsheet text formatting.
	r.Engines[0].Modules[0].Advice = "=fictional, \"one\""
	r.Engines[0].Modules[1].Previous = nil
	r.Engines[1].Comparison = nil
	var out bytes.Buffer
	if err := writeInputReport(&out, r, "csv"); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 1+maxInputEngines*len(allModules) || len(rows[0]) != 23 {
		t.Fatal("wrong CSV dimensions", err)
	}
	if rows[1][10] != "'=fictional, \"one\"" || rows[2][21] != "" || rows[2][22] != "" {
		t.Fatal("incorrect text or prior fields", rows[1], rows[2])
	}
	next := rows[1+len(allModules)]
	if next[0] != r.Engines[1].Label || next[18] != "" || next[19] != "" || next[20] != "" {
		t.Fatal("stale engine fields", next)
	}
	failed := &interruptedExport{err: errors.New("synthetic write interrupted")}
	if err := writeInputReport(failed, r, "csv"); !errors.Is(err, failed.err) || failed.calls != 2 {
		t.Fatal("missing or retried write error", err, failed.calls)
	}
}

func TestInputReportRepeatedFields(t *testing.T) {
	// Cover repeated short keys, the bounded cache filling up, and long
	// names that bypass it. Each sibling must use its own duplicate check.
	for _, size := range []int{1, 64, 65, 128} {
		for _, width := range []int{5, 64, 65, 200} {
			fields := make([]string, size)
			for i := range fields {
				fields[i] = fmt.Sprintf("%q:1", fmt.Sprintf("k%0*d", width-1, i))
			}
			keys := strings.Join(fields, ",")
			body := "[{" + keys + "},{" + keys
			if !unambiguousInputs([]byte(body + "}]")) {
				t.Fatalf("rejected independent fields, size %d width %d", size, width)
			}
			for _, duplicate := range []string{
				fields[0], strings.ToUpper(fields[size-1]),
				strings.Replace(fields[0], "k", `\u006b`, 1),
				strings.Replace(fields[size-1], "k", "\u212a", 1),
			} {
				if unambiguousInputs([]byte(body + "," + duplicate + "}]")) {
					t.Fatalf("missed duplicate, size %d width %d", size, width)
				}
			}
		}
	}
}

func TestInputReportSnapshotFieldPresence(t *testing.T) {
	snapshot := sampleRoster([]string{"api_fortress"}, sampleReceipt(inputTestClock))
	for _, key := range []string{`"snapshots"`, `"Snapshots"`, `"snap\u0073hots"`} {
		// The ordinary snapshot is otherwise valid. Explicit null must
		// still select the fleet reader, which requires an array.
		for _, bad := range []string{"null", "false", "{}", `""`} {
			s := strings.TrimSuffix(snapshot, "}") + "," + key + ":" + bad + "}"
			if _, err := readInputReport(strings.NewReader(s), nil); err == nil {
				t.Fatalf("treated %s as absent", key)
			}
		}
		good := `{"expected":["solo"],` + key + `:[]}`
		r, err := readInputReport(strings.NewReader(good), nil)
		if err != nil || r.Missing != 1 || r.Received != 0 {
			t.Fatalf("empty fleet %s: %v", key, err)
		}
	}
}

// Include standard input decoding and both saved periods in this timer.
// Keep disk latency, process startup and engine operation outside it.
func BenchmarkInputCSVComparison(b *testing.B) {
	raw := fullInputPair(maxInputEngines)
	windows := inputWindows{"api_fortress": time.Minute}
	for _, tc := range []struct {
		name  string
		write func(io.Writer, inputReport, string) error
	}{
		{"detail", writeInputReport}, {"counts", writeModuleCounts},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r, err := readInputReport(strings.NewReader(raw), windows)
				if err != nil {
					b.Fatal(err)
				}
				if err := tc.write(io.Discard, r, "csv"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
