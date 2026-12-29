package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func savedSourceReply(monitor string) string {
	return `{"total":1,"modules":[{"name":"runtime_watcher","enabled":true,"evidence":{"file_integrity":{"fixture":true},"process_monitor":` + monitor + `}}]}`
}

func TestSavedSourceChange(t *testing.T) {
	a := savedSourceReply(`{"state":"observed","tracked":0,"kernel_events":{"state":"observed","execs":91827364}}`)
	b := savedSourceReply(`{"state":"stopped","tracked":0,"kernel_events":{"state":"unavailable","execs":91827364}}`)
	c := savedPair(t, a+b)
	if c.Changed != 1 || c.Compared != 2 || *c.Lost != 0 || *c.Gained != 0 || c.HasDifferences() {
		t.Fatalf("two source labels changed in one readable module, got %d changed modules and %d comparable sections", c.Changed, c.Compared)
	}
	for _, format := range []string{"table", "html", "json"} {
		var out bytes.Buffer
		if err := c.write(&out, format); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		for _, v := range []string{"Observed", "Stopped", "Unavailable"} {
			if !strings.Contains(text, v) {
				t.Error(format, v)
			}
		}
		for _, v := range []string{"91827364", "Only module states changed.", "Module states and section availability match."} {
			if strings.Contains(text, v) {
				t.Error(format, v)
			}
		}
		if format == "table" {
			for _, l := range strings.Split(text, "\n") {
				if len(l) > 79 {
					t.Error(l)
				}
			}
		}
		if format == "html" && (!strings.Contains(text, "Changes only (1)") || !strings.Contains(text, `href="#source-states"`) || !strings.Contains(text, `id="source-states"`) || !strings.Contains(text, `.sources:target h3{forced-color-adjust:none;background:Highlight;color:HighlightText;`)) {
			t.Error("no link or filter")
		}
		if format == "json" && (!json.Valid(out.Bytes()) || strings.Count(text, `"reported_sources"`) != 1) {
			t.Fatal("missing saved sources")
		}
	}
}

func TestSavedSourceFields(t *testing.T) {
	source := func(r moduleComparison) []sourceComparison {
		t.Helper()
		for _, row := range r.Modules {
			if row.Name == "runtime_watcher" && len(row.Sources) == 2 {
				return row.Sources
			}
		}
		t.Fatal("missing normalized source labels")
		return nil
	}
	for i, keys := range [][]string{
		{"interval_seconds", "tracked", "observed_starts", "dropped_starts", "failed_polls", "unreadable", "command_line_unknown", "baseline"},
		{"forks", "execs", "exits", "loss_signals", "extra_polls"},
	} {
		for _, key := range keys {
			t.Run(key, func(t *testing.T) {
				fixture := func(value string) string {
					fields := `"` + key + `":` + value
					if i == 1 {
						fields = `"kernel_events":{"state":"observed",` + fields + `}`
					}
					return savedSourceReply(`{"state":"observed",` + fields + `}`)
				}
				valid := "0"
				invalid := []string{"null", `"PRIVATE"`, "1.2", "-1", "false", "18446744073709551616"}
				if i == 0 && key == "interval_seconds" {
					valid = "60"
					invalid = append(invalid, "0", "61")
				}
				for _, bad := range invalid {
					for _, reverse := range []bool{false, true} {
						before, after := fixture(valid), fixture(bad)
						if reverse {
							before, after = after, before
						}
						c := savedPair(t, before+after)
						rows := source(c)
						d := rows[i]
						if c.Changed != 1 || *c.Lost != 0 || *c.Gained != 0 || d.Total != len(keys) || d.Baseline != d.Candidate || !d.Changed || rows[1-i].Changed {
							t.Fatal(c)
						}
						lost, got, x, y := d.Lost, d.Gained, d.BaselineFields, d.CandidateFields
						if reverse {
							lost, got, x, y = got, lost, y, x
						}
						if len(lost) != 1 || lost[0] != key || got == nil || len(got) != 0 || x != 1 || y != 0 {
							t.Fatal(d)
						}
					}
				}
			})
		}
	}
	// A replacement can leave both field counts unchanged. It must still be visible.
	a := savedSourceReply(`{"state":"observed","tracked":0,"kernel_events":{"state":"observed","forks":1}}`)
	b := savedSourceReply(`{"state":"observed","baseline":1,"kernel_events":{"state":"observed","execs":1}}`)
	c := savedPair(t, a+b)
	rows := source(c)
	if c.Changed != 1 || c.HasDifferences() || !c.HasSourceChanges() || strings.Join(rows[0].Lost, ",") != "tracked" || strings.Join(rows[0].Gained, ",") != "baseline" || strings.Join(rows[1].Lost, ",") != "forks" || strings.Join(rows[1].Gained, ",") != "execs" {
		t.Fatal(rows)
	}
}

func TestSavedSourceScope(t *testing.T) {
	a := savedSourceReply(`{"state":"PRIVATE","kernel_events":null}`)
	b := savedSourceReply(`{"state":"BAD","kernel_events":{"state":"PRIVATE"}}`)
	c := savedPair(t, a+b)
	for _, r := range c.Modules {
		if r.Name != "runtime_watcher" {
			if len(r.Sources) > 0 || r.Changed {
				t.Fatal("crossed module boundaries")
			}
			continue
		}
		if len(r.Sources) != 2 || r.Sources[0].Changed || r.Sources[0].Baseline != "Unknown" || !r.Sources[1].Changed || r.Sources[1].Baseline != "Not reported" || r.Sources[1].Candidate != "Unknown" {
			t.Fatal(r)
		}
	}
}

func TestSavedSourceVisibility(t *testing.T) {
	first := savedSourceReply(`{"state":"observed","tracked":0,"kernel_events":{"state":"observed","execs":0}}`)
	for _, tc := range []struct {
		candidate     string
		changed, loss int
		show          bool
	}{
		{savedSourceReply(`{"state":"observed","tracked":1133,"kernel_events":{"state":"observed","execs":91827364,"PRIVATE":1}}`), 0, 0, true},
		{savedSourceReply(`{"state":"observed","tracked":0,"kernel_events":{"state":"observed","forks":0}}`), 1, 0, true},
		{savedSourceReply(`{"state":"observed","tracked":0}`), 1, 0, true},
		{savedSourceReply(`{"state":"PRIVATE","kernel_events":{"state":"PRIVATE"}}`), 1, 0, true},
		{savedSourceReply(`null`), 1, 1, false},
		{savedSourceReply(`{}`), 1, 1, false},
		{savedSourceReply(`"PRIVATE"`), 1, 1, false},
		{strings.Replace(first, `"enabled":true`, `"enabled":false`, 1), 1, 0, false},
		{pairEmpty, 1, 0, false},
	} {
		for _, rev := range []bool{false, true} {
			raw := first + tc.candidate
			if rev {
				raw = tc.candidate + first
			}
			c := savedPair(t, raw)
			if c.Changed != tc.changed {
				t.Error("wrong change count", tc.candidate, rev)
			}
			if c.Compared != 0 {
				loss, gain := *c.Lost, *c.Gained
				if rev {
					loss, gain = gain, loss
				}
				if loss != tc.loss || gain != 0 {
					t.Error(loss, gain)
				}
			}
			for _, format := range []string{"json", "html", "table"} {
				var out bytes.Buffer
				if err := c.write(&out, format); err != nil {
					t.Fatal(err)
				}
				text := out.String()
				token := map[string]string{"json": `"reported_sources"`, "html": `id="source-states"`, "table": "Process monitor (overall)"}[format]
				if strings.Contains(text, token) != tc.show || strings.Contains(text, "PRIVATE") || strings.Contains(text, "91827364") {
					t.Error("scope or input echo", format, tc.candidate)
				}
				if format == "table" {
					for _, line := range strings.Split(text, "\n") {
						if len(line) > 79 {
							t.Errorf("long text %q", line)
						}
					}
				}
			}
		}
	}
}
