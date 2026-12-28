package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const mixedReceipt = `{"samples":16,"reported":1,"missing":1,"truncated":2,"unavailable":3,"stale":4,"inconsistent":5,"last":"reported","last_receipt":"2026-12-28T07:59:55Z","private":"private-source"}`

func TestInputReportGapReasons(t *testing.T) {
	var names []string
	limits := inputWindows{}
	for _, m := range allModules {
		names = append(names, m.Name)
		limits[m.Name] = time.Minute
	}
	body := sampleRoster(names, mixedReceipt)
	r, err := readInputReport(strings.NewReader(body), limits)
	if err != nil {
		t.Fatal(err)
	}
	engine := r.Engines[0]
	if engine.WithGaps != 16 || engine.Overdue != 0 || engine.ReviewCount() != 16 {
		t.Fatal(engine.WithGaps, engine.Overdue)
	}
	want := inputGapCounts{1, 2, 3, 4, 5}
	for _, row := range engine.Modules {
		if row.GapCounts == nil || *row.GapCounts != want || !row.HasGaps() || *row.Gaps != 15 || row.Timing != "within" || row.State != "reported" {
			t.Fatal(row)
		}
	}
	var status monitorStatus
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	renderInputSummary(&plain, status)
	for _, kind := range []string{"dashboard", "table", "html", "json", "csv"} {
		var buf bytes.Buffer
		if kind == "dashboard" {
			buf.Write(plain.Bytes())
		} else if err := writeInputReport(&buf, r, kind); err != nil {
			t.Fatal(err)
		}
		result := buf.String()
		if strings.Contains(result, "private-") {
			t.Fatal(kind, "supplied fields disclosed")
		}
		switch kind {
		case "json":
			if strings.Count(result, `"gap_counts":{"missing":1,"truncated":2,"unavailable":3,"stale":4,"inconsistent":5}`) != 16 {
				t.Fatal("gap counts missing")
			}
		case "csv":
			rows, err := csv.NewReader(&buf).ReadAll()
			if err != nil || len(rows) != 17 || len(rows[0]) != 16 || rows[1][8] != "15" {
				t.Fatal("CSV schema or totals changed", err)
			}
		case "html":
			checkSavedBrand(t, result)
			if strings.Count(result, `<small class="gap-reasons">missing 1, truncated 2, unavailable 3, stale 4, inconsistent 5</small>`) != 16 ||
				!strings.Contains(result, `aria-describedby="gaps-help"`) || !strings.Contains(result, "Gaps only · 16 of 16 modules") || strings.Contains(result, "<script") {
				t.Fatal("gap detail or filter missing")
			}
		default:
			for _, label := range want.reasons() {
				if strings.Count(result, label) != 16 {
					t.Fatal(kind, label)
				}
			}
		}
		if kind != "dashboard" {
			buf.Reset()
			if err := writeModuleCounts(&buf, r, kind); err != nil || strings.Contains(buf.String(), "inconsistent 5") || strings.Contains(buf.String(), "gap_counts") {
				t.Fatal("unexpected counts-only output", err)
			}
		}
	}
}

func TestInputReportGapEmptyAndHelp(t *testing.T) {
	for _, q := range []string{"gap reasons", "gaps-only"} {
		hint := finderHelp(q, nil, nil)
		if !strings.Contains(hint, "HTML filter\n  Gaps only") || !strings.Contains(hint, "--inputs-stdin") {
			t.Fatal(hint)
		}
	}
	data := sampleRoster([]string{"api_fortress"}, zeroSelectedInputFixture)
	r, err := readInputReport(strings.NewReader(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeInputReport(&out, r, "html"); err != nil || !strings.Contains(out.String(), "0 of 16 modules · No sampled inputs to evaluate") {
		t.Fatal("no samples caption", err)
	}
}

func TestInputReportGapUnknown(t *testing.T) {
	clean := strings.Replace(strings.Replace(mixedReceipt, `"samples":16`, `"samples":1`, 1), `"missing":1,"truncated":2,"unavailable":3,"stale":4,"inconsistent":5`, `"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0`, 1)
	for _, tc := range []struct{ data, state string }{
		{clean, "reported"}, {zeroSelectedInputFixture, "empty"}, {"null", "unknown"},
		{strings.Replace(mixedReceipt, `"missing":1,`, "", 1), "unknown"},
		{strings.Replace(mixedReceipt, `"samples":16`, `"samples":2`, 1), "unknown"},
		{strings.Replace(mixedReceipt, "07:59:55", "08:00:01", 1), "unknown"},
	} {
		r, err := readInputReport(strings.NewReader(sampleRoster([]string{"network_guardian"}, tc.data)), nil)
		if err != nil {
			t.Fatal(err)
		}
		row := r.Engines[0].Modules[0]
		if row.State != tc.state || row.HasGaps() || row.GapCounts.Text() != "" || r.Engines[0].WithGaps != 0 {
			t.Fatal(row)
		}
		if tc.data == clean {
			if row.GapCounts == nil || *row.GapCounts != (inputGapCounts{}) || row.Gaps == nil || *row.Gaps != 0 {
				t.Fatal("measured zero lost")
			}
		} else if row.GapCounts != nil || row.Gaps != nil {
			t.Fatal("absent counts became measured")
		}
	}
}

func TestInputEvidenceGapWidths(t *testing.T) {
	const huge = `{"samples":9007199254740991,"reported":1,"missing":1801439850948198,"truncated":1801439850948198,"unavailable":1801439850948198,"stale":1801439850948198,"inconsistent":1801439850948198,"last":"reported","last_receipt":"2026-12-28T07:59:55Z"}`
	s := fixtureInputView(t, `"2026-12-28T08:00:00Z"`, []map[string]any{{"name": "api_fortress", "enabled": true, "input_summary": json.RawMessage(huge)}})
	var text strings.Builder
	renderInputSummary(&text, s)
	if strings.Count(text.String(), "1801439850948198") != 5 {
		t.Fatal(text.String())
	}
	for _, line := range strings.Split(text.String(), "\n") {
		if len(line) > 80 {
			t.Fatal(line)
		}
	}
	var modules []map[string]any
	for i := range maxInputEvidenceModules {
		modules = append(modules, map[string]any{"name": fmt.Sprintf("item_%03d", i), "enabled": true, "input_summary": json.RawMessage(mixedReceipt)})
	}
	f := monitorFrame{status: fixtureInputView(t, "", modules)}
	for width := 32; width <= 112; width++ {
		label := selectedEvidenceWidth(f.status, nil, width)
		if !strings.Contains(label, "age unknown 128") || !(strings.Contains(label, "gaps 128") || strings.Contains(label, "gaps since start 128")) {
			t.Fatal(label)
		}
		frame := f.render(width+1, 36, monitorOptions{terminal: true})
		for _, line := range strings.Split(label, "\n") {
			if len(line) > width || !strings.Contains(frame, line) {
				t.Fatal(width, line, frame)
			}
		}
	}
	for _, m := range []monitorStatus{{}, fixtureInputView(t, "", []map[string]any{}), fixtureInputView(t, "", append(modules, modules[0]))} {
		if label := selectedEvidenceWidth(m, nil, 32); len(label) > 32 || strings.Contains(label, "gaps 0") {
			t.Fatal(label)
		}
	}
}

func TestInputCompareGapFilter(t *testing.T) {
	r, err := readInputReport(strings.NewReader(fullInputPair(2)), inputWindows{"api_fortress": time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, engine := range r.Engines {
		if engine.ChangedWithGaps() != 1 || engine.WithGaps != 16 || *engine.Comparison.Changed != 1 {
			t.Fatal(engine)
		}
	}
	var out bytes.Buffer
	if err := writeInputReport(&out, r, "html"); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "Changed with gaps · 1 of 16 modules") != 2 || strings.Count(out.String(), `class="changed" data-gaps`) != 2 {
		t.Fatal("intersection count")
	}
}
