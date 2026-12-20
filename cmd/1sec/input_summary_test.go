package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInputEvidenceDisplay(t *testing.T) {
	const complete = `{"samples":4,"reported":3,"missing":0,"truncated":0,"unavailable":0,"stale":1,"inconsistent":0,"last":"stale","last_receipt":"2026-12-19T10:00:00+01:00"}`
	const quiet = `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`
	const inventory = `{"expected":3,"reported_matches":1,"different":0,"unknown":2,"stale":1}`
	withInventory := func(i string) string { return complete[:len(complete)-1] + `,"inventory":` + i + "}" }
	for _, tc := range []struct{ name, body, want, reject string }{
		{"valid", withInventory(inventory), "3/4", "inventory unknown"},
		{"quiet", quiet, "no samples", "unknown"},
		{"zero with last", strings.Replace(quiet, "{", "{\"last\":\"reported\",", 1), "unknown", "no samples"},
		{"zero with report", strings.Replace(quiet, `"reported":0`, `"reported":1`, 1), "unknown", "no samples"},
		{"missing counter", strings.Replace(complete, `"missing":0,`, "", 1), "unknown", "3/4"},
		{"incomplete total", strings.Replace(complete, `"reported":3`, `"reported":2`, 1), "unknown", "2/4"},
		{"no such last state", strings.Replace(complete, `"last":"stale"`, `"last":"missing"`, 1), "unknown", "3/4"},
		{"unknown last state", strings.Replace(complete, `"last":"stale"`, `"last":"other"`, 1), "unknown", "3/4"},
		{"missing receipt", strings.Replace(complete, `"2026-12-19T10:00:00+01:00"`, "null", 1), "unknown", "3/4"},
		{"negative", strings.Replace(complete, `"missing":0`, `"missing":-1`, 1), "unknown", "3/4"},
		{"overflow", strings.Replace(complete, `"missing":0`, `"missing":18446744073709551615`, 1), "unknown", "3/4"},
		{"inventory sum", withInventory(strings.Replace(inventory, `"expected":3`, `"expected":4`, 1)), "inventory unknown", "4 expected"},
		{"inventory incomplete", withInventory(strings.Replace(inventory, `"different":0,`, "", 1)), "inventory unknown", "3 expected"},
		{"inventory stale", withInventory(strings.Replace(inventory, `"stale":1`, `"stale":3`, 1)), "inventory unknown", "3 expected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var status monitorStatus
			if err := json.Unmarshal([]byte(`{"modules":[{"name":"edge","enabled":true,"input_summary":`+tc.body+`},{"name":"old","enabled":true}]}`), &status); err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			renderInputSummary(&b, status)
			output := b.String()
			if !strings.Contains(output, tc.want) || strings.Contains(output, tc.reject) || strings.Contains(output, "old") {
				t.Fatal(output)
			}
			if tc.want == "inventory unknown" || tc.name == "valid" {
				for _, s := range []string{"3/4", "stale", "09:00:00"} {
					if !strings.Contains(output, s) {
						t.Fatal(output)
					}
				}
			}
			if tc.name == "valid" && !strings.Contains(output, "3 expected, 1 reported matches, 0 different, 2 unknown (1 stale)") {
				t.Fatal(output)
			}
		})
	}
}
