package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSavedGapCounts(t *testing.T) {
	const max = "18446744073709551615"
	a := savedSourceReply(`{"dropped_starts":0,"failed_polls":18446744073709551615,"unreadable":2,"command_line_unknown":1,"tracked":92835637,"kernel_events":{"loss_signals":5}}`)
	b := savedSourceReply(`{"dropped_starts":18446744073709551615,"failed_polls":0,"unreadable":2,"command_line_unknown":0,"tracked":92835637,"kernel_events":{"loss_signals":6,"PRIVATE":92835637}}`)
	run := func(doc, format string, counts bool) string {
		t.Helper()
		args := []string{"--compare", "--format", format}
		if counts {
			args = append(args, "--gap-counts")
		}
		var out bytes.Buffer
		if err := runModuleEvidence(args, strings.NewReader(doc), &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "92835637") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal("unexpected data in output")
		}
		return out.String()
	}
	for _, mode := range []string{"json", "html", "table"} {
		old := run(a+b, mode, false)
		got := run(a+b, mode, true)
		if strings.Contains(old, max) || strings.Contains(old, "gap_counts") || strings.Contains(old, "Runtime Watcher gap counts") {
			t.Fatal("counts in default output", mode)
		}
		for _, text := range []string{max, "Higher", "Lower", "Equal", "Loss signals", "lost events"} {
			if !strings.Contains(got, text) {
				t.Error(mode, text)
			}
		}
		if mode == "html" {
			checkSavedBrand(t, got)
		}
		if mode == "html" && (!strings.Contains(got, `aria-labelledby="gap-counts"`) || strings.Index(got, `id="gap-counts"`) > strings.Index(got, `id="rows"`)) {
			t.Error("counts must be labelled and outside the catalog filter")
		}
		if mode == "table" {
			for _, line := range strings.Split(got, "\n") {
				if len(line) > 79 {
					t.Error("wide line", line)
				}
			}
		}
	}
	for _, swap := range []bool{false, true} {
		doc := a + b
		higher, lower := "Higher", "Lower"
		if swap {
			doc = b + a
			higher, lower = lower, higher
		}
		var c moduleComparison
		got := run(doc, "json", true)
		if err := json.Unmarshal([]byte(got), &c); err != nil || c.Changed != 0 || len(c.GapCounts) != 5 || !strings.Contains(got, `"18446744073709551615"`) {
			t.Fatal("value changes must leave module totals alone", err)
		}
		keys := []string{"dropped_starts", "failed_polls", "unreadable", "command_line_unknown", "loss_signals"}
		want := []string{higher, lower, "Equal", lower, higher}
		for i, v := range c.GapCounts {
			if v.Key != keys[i] || v.Reading != want[i] {
				t.Error(i, v)
			}
		}
		if !swap && (c.GapCounts[0].Before() != "0" || c.GapCounts[0].After() != max) {
			t.Fatal("precision lost")
		}
	}
}

func TestSavedGapCountsUnknown(t *testing.T) {
	zero := savedSourceReply(`{"failed_polls":0}`)
	for _, doc := range []string{
		pairEmpty, strings.Replace(zero, `"enabled":true`, `"enabled":false`, 1),
		savedSourceReply("null"), savedSourceReply(`{"failed_polls":null}`),
		savedSourceReply(`{"failed_polls":-1}`), savedSourceReply(`{"failed_polls":"0"}`),
		savedSourceReply(`{"failed_polls":18446744073709551616}`),
	} {
		for i, pair := range []string{zero + doc, doc + zero} {
			c, err := readModuleComparison(strings.NewReader(pair), true, nil)
			if err != nil || len(c.GapCounts) != 5 {
				t.Fatal(err)
			}
			for _, row := range c.GapCounts {
				if row.Reading != "Unknown" {
					t.Fatal("unknown became comparable", row)
				}
				if row.Key == "failed_polls" {
					wantBefore, wantAfter := "0", "—"
					if i == 1 {
						wantBefore, wantAfter = wantAfter, wantBefore
					}
					if row.Before() != wantBefore || row.After() != wantAfter {
						t.Fatalf("zero confused with missing: %q and %q", row.Before(), row.After())
					}
				}
			}
		}
	}
	var out bytes.Buffer
	if err := runModuleEvidence([]string{"--compare", "--gap-counts", "--json"}, strings.NewReader(pairEmpty+pairEmpty), &out); err != nil || strings.Count(out.String(), `"candidate":null`) != 5 {
		t.Error("expected five null candidates", err)
	}
	src := strings.NewReader(zero)
	out.Reset()
	if err := runModuleEvidence([]string{"--gap-counts"}, src, &out); err == nil || src.Len() != len(zero) || out.Len() != 0 {
		t.Error("read input without --compare")
	}
	for _, pair := range []string{zero, zero + zero + zero, zero + savedSourceReply(`{"failed_polls":1,"failed_polls":2}`)} {
		if err := runModuleEvidence([]string{"--compare", "--gap-counts"}, strings.NewReader(pair), &out); err == nil || out.Len() != 0 {
			t.Fatal("partial comparison")
		}
	}
}
