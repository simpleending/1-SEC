package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Cross every readable/gap state in both directions. A changed reason can
// belong in both the change list and the gap list, but only one total.
func TestSavedPairSectionAccounting(t *testing.T) {
	const shell = `{"total":1,"modules":[{"name":"iot_shield","enabled":true,"evidence":%s}]}`
	cases := []struct{ input, state string }{
		{`{}`, "absent"}, {`{"device_inventory":null}`, "null"},
		{`{"device_inventory":{}}`, "empty"}, {`{"device_inventory":false}`, "invalid"},
		{`false`, "invalid_parent"}, {`{"device_inventory":{"fixture":0}}`, "readable"},
	}
	for _, a := range cases {
		for _, b := range cases {
			c := savedPair(t, fmt.Sprintf(shell, a.input)+fmt.Sprintf(shell, b.input))
			var v struct {
				Readable *int `json:"readable_in_both"`
				Gaps     *int `json:"gaps_in_both"`
				Modules  []struct {
					Name string              `json:"name"`
					Gaps []sectionDifference `json:"shared_gaps"`
				} `json:"modules"`
			}
			data, err := json.Marshal(c)
			if err != nil || json.Unmarshal(data, &v) != nil || v.Readable == nil || v.Gaps == nil {
				t.Fatal("missing availability totals")
			}
			isGap := a.state != "readable" && b.state != "readable"
			if c.Compared != 1 || *v.Readable+*v.Gaps+*c.Lost+*c.Gained != 1 || (*v.Readable == 1) != (a.state == "readable" && b.state == "readable") || (*v.Gaps == 1) != isGap || (c.Changed == 1) != (a.state != b.state) {
				t.Fatal(a, b, c)
			}
			count := 0
			for _, m := range v.Modules {
				if m.Gaps == nil {
					t.Fatal("expected an array for", m.Name)
				}
				for _, g := range m.Gaps {
					if m.Name != "iot_shield" || g != (sectionDifference{"device_inventory", a.state, b.state}) {
						t.Fatal(a, b, g)
					}
					count++
				}
			}
			if count != *v.Gaps {
				t.Fatal(a, b, count)
			}
		}
	}
}

func TestSavedPairSharedGapScope(t *testing.T) {
	const unmapped = `{"total":1,"modules":[{"name":"cloud_posture","enabled":true}]}`
	const disabled = `{"total":1,"modules":[{"name":"api_fortress","enabled":false}]}`
	for _, doc := range []string{pairEmpty + pairFirst, pairFirst + disabled, unmapped + unmapped} {
		c := savedPair(t, doc)
		if c.Compared != 0 || c.ReadableBoth != nil || c.GapsBoth != nil || c.HasSharedGaps() {
			t.Fatal(c)
		}
		for _, mode := range []string{"json", "table", "html"} {
			var out bytes.Buffer
			if err := c.write(&out, mode); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if strings.Contains(text, "Gaps in both replies") || strings.Contains(text, `href="#shared-gaps"`) {
				t.Fatal("invented comparison", mode)
			}
			if mode == "json" && (!strings.Contains(text, `"gaps_in_both":null`) || !strings.Contains(text, `"readable_in_both":null`)) {
				t.Fatal(text)
			}
		}
	}
	for _, doc := range []string{pairFirst + pairSecond, pairSecond + pairFirst} {
		c := savedPair(t, doc)
		if !c.SingleSharedGap() || *c.ReadableBoth != 0 || c.Changed != 5 || *c.Lost != 1 || *c.Gained != 1 {
			t.Fatal(c)
		}
		var out bytes.Buffer
		if err := c.write(&out, "html"); err != nil {
			t.Fatal(err)
		}
		_, after, ok := strings.Cut(out.String(), `id="shared-gaps"`)
		if !ok || !strings.Contains(after, "enforcement_outcomes") || strings.Contains(after, "request_checks") || strings.Contains(after, "response_header_inputs") || strings.Contains(after, "PRIVATE") {
			t.Fatal("gap list does not match the replies")
		}
	}
	const complete = `{"total":1,"modules":[{"name":"iot_shield","enabled":true,"evidence":{"device_inventory":{"fixture":0}}}]}`
	c := savedPair(t, complete+complete)
	if c.GapsBoth == nil || *c.GapsBoth != 0 || *c.ReadableBoth != 1 || c.HasSharedGaps() {
		t.Fatal(c)
	}
}

func TestSavedPairSharedGapOutput(t *testing.T) {
	// Neither reply supplies a usable request_checks section, even though
	// the two module states and gap reasons match exactly.
	const reply = `{"total":1,"modules":[{"name":"api_fortress","enabled":true,"evidence":{"response_header_inputs":{"PRIVATE":1},"request_checks":null}}]}`
	c := savedPair(t, reply+reply)
	if c.Changed != 0 || *c.Lost != 0 || *c.Gained != 0 || c.Compared != 3 {
		t.Fatal(c)
	}
	for _, mode := range []string{"table", "json", "html"} {
		t.Run(mode, func(t *testing.T) {
			var out bytes.Buffer
			if err := c.write(&out, mode); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			for _, token := range []string{"request_checks", "enforcement_outcomes", "null", "absent"} {
				if !strings.Contains(text, token) {
					t.Fatalf("identical gaps not shown: missing %s", token)
				}
			}
			if strings.Contains(text, "PRIVATE") {
				t.Fatal("copied unrecognized value")
			}
			switch mode {
			case "table":
				if !strings.Contains(text, "1 readable in both") || !strings.Contains(text, "2 gaps in both") || !strings.Contains(text, "Gaps in both replies") {
					t.Fatal(text)
				}
				for _, line := range strings.Split(text, "\n") {
					if len(line) > 79 {
						t.Fatalf("wide line %q", line)
					}
				}
			case "html":
				for _, token := range []string{`href="#shared-gaps"`, `id="shared-gaps" tabindex="-1"`, "Gaps in both replies", "0 / 16", "Values inside sections can still differ."} {
					if strings.Count(text, token) != 1 {
						t.Errorf("expected one %q", token)
					}
				}
				if strings.Contains(text, `id="changes"`) || strings.Contains(text, "<script") {
					t.Fatal("identical pair should require no filters or scripts")
				}
			case "json":
				if !strings.Contains(text, `"readable_in_both":1`) || !strings.Contains(text, `"gaps_in_both":2`) || strings.Count(text, `"shared_gaps":`) != 16 {
					t.Fatal(text)
				}
			}
		})
	}
}
