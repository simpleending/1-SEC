package main

import (
	"encoding/json"
	"fmt"
	"io"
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
		{"quiet", quiet, "no selected samples", "unknown"},
		{"zero with last", strings.Replace(quiet, "{", "{\"last\":\"reported\",", 1), "unknown", "no selected samples"},
		{"zero with report", strings.Replace(quiet, `"reported":0`, `"reported":1`, 1), "unknown", "no selected samples"},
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
			if !strings.Contains(output, tc.want) || strings.Contains(output, tc.reject) || !strings.Contains(output, "old") || !strings.Contains(output, "summary not reported") {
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

const selectedInputFixture = `{"samples":4,"reported":3,"missing":0,"truncated":0,"unavailable":0,"stale":1,"inconsistent":0,"last":"stale","last_receipt":"2026-12-19T10:00:00+01:00"}`
const zeroSelectedInputFixture = `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`

func fixtureInputView(t testing.TB, timestamp string, modules []map[string]any) monitorStatus {
	t.Helper()
	reply := map[string]any{"status": "running", "modules": modules}
	if timestamp != "" {
		reply["timestamp"] = json.RawMessage(timestamp)
	}
	raw, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var status monitorStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatalf("optional timestamp must not invalidate status: %v", err)
	}
	if status.Status != "running" {
		t.Fatal("status lost")
	}
	return status
}

func selectedFixtureModules() []map[string]any {
	return []map[string]any{
		{"name": "sample", "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)},
	}
}

func TestInputEvidenceSnapshotClock(t *testing.T) {
	for _, tc := range []struct {
		name, timestamp, age string
		inconsistent         bool
	}{
		{"same-engine-clock", `"2026-12-19T09:00:30Z"`, "30s", false},
		{"offset", `"2026-12-19T10:00:30+01:00"`, "30s", false},
		{"exact", `"2026-12-19T09:00:00Z"`, "0s", false},
		{"legacy", "", "unknown", false},
		{"null", "null", "unknown", false},
		{"invalid", `"not-a-time"`, "unknown", false},
		{"invalid-type", `{"status":"missing"}`, "unknown", false},
		{"zero-clock", `"0001-01-01T00:00:00Z"`, "unknown", false},
		{"receipt-after-snapshot", `"2026-12-19T08:59:59Z"`, "unknown", true},
		{"interval-out-of-range", `"9999-01-01T00:00:00Z"`, "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := fixtureInputView(t, tc.timestamp, selectedFixtureModules())
			var b strings.Builder
			renderInputSummary(&b, status)
			output := b.String()
			want := "receipt age at engine snapshot: " + tc.age
			if !strings.Contains(output, want) {
				t.Fatalf("want %q: %s", want, output)
			}
			if tc.inconsistent {
				if !strings.Contains(output, "input evidence unknown") || strings.Contains(output, "3/4 reported") || strings.Contains(output, "received 2026") {
					t.Fatal(output)
				}
			} else if !strings.Contains(output, "3/4 reported") || !strings.Contains(output, "2026-12-19T09:00:00Z") {
				t.Fatal(output)
			}
			if !strings.Contains(output, "Detector execution and expected cadence: not measured.") {
				t.Fatal(output)
			}
			if strings.Contains(output, "healthy") || strings.Contains(output, "all clear") {
				t.Fatal("false health claim", output)
			}
		})
	}
}

func TestInputEvidenceCompleteRoster(t *testing.T) {
	names := []string{"network_guardian", "api_fortress", "iot_shield", "injection_shield", "supply_chain", "ransomware", "auth_fortress", "deepfake_shield", "identity_monitor", "llm_firewall", "ai_containment", "data_poisoning", "quantum_crypto", "runtime_watcher", "cloud_posture", "ai_analysis_engine"}
	var modules []map[string]any
	for i, name := range names {
		m := map[string]any{"name": name}
		switch i % 4 {
		case 0:
			m["enabled"] = true
			m["input_summary"] = json.RawMessage(selectedInputFixture)
		case 1:
			m["enabled"] = false
			m["input_summary"] = json.RawMessage(selectedInputFixture)
		case 2:
			m["enabled"] = true
		case 3:
			m["enabled"] = true
			m["input_summary"] = json.RawMessage(zeroSelectedInputFixture)
		}
		modules = append(modules, m)
	}
	status := fixtureInputView(t, `"2026-12-19T09:00:30Z"`, modules)
	var b strings.Builder
	renderInputSummary(&b, status)
	output := b.String()
	for _, name := range names {
		if strings.Count(output, name) != 1 {
			t.Fatalf("missing or duplicate %q: %s", name, output)
		}
	}
	for _, want := range []string{"3/4 reported", "configured off", "summary not reported", "no selected samples", "receipt age at engine snapshot: 30s"} {
		if strings.Count(output, want) != 4 {
			t.Fatalf("want four %q: %s", want, output)
		}
	}
}

func TestInputEvidenceOptionalAndAmbiguousRoster(t *testing.T) {
	modules := []map[string]any{
		{"name": "no_config", "input_summary": json.RawMessage(selectedInputFixture)},
		{"name": "no_summary", "enabled": true},
		{"name": "null_summary", "enabled": true, "input_summary": json.RawMessage("null")},
		{"name": "duplicate", "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)},
		{"name": "duplicate", "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)},
		{"name": "", "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)},
	}
	status := fixtureInputView(t, `"2026-12-19T09:00:30Z"`, modules)
	var b strings.Builder
	renderInputSummary(&b, status)
	output := b.String()
	for _, want := range []string{"configuration unknown", "summary not reported", "ambiguous module name", "invalid module name"} {
		if !strings.Contains(output, want) {
			t.Fatalf("missing %q: %s", want, output)
		}
	}
	if strings.Count(output, "summary not reported") != 2 || strings.Count(output, "ambiguous module name") != 2 || strings.Contains(output, "3/4 reported") || strings.Contains(output, "received 2026") {
		t.Fatal(output)
	}
	b.Reset()
	status = fixtureInputView(t, "", nil)
	renderInputSummary(&b, status)
	if !strings.Contains(b.String(), "module roster not reported") {
		t.Fatal(b.String())
	}
	var tooMany []map[string]any
	for i := 0; i < 129; i++ {
		tooMany = append(tooMany, map[string]any{"name": fmt.Sprintf("module%d", i), "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)})
	}
	b.Reset()
	renderInputSummary(&b, fixtureInputView(t, `"2026-12-19T09:00:30Z"`, tooMany))
	if !strings.Contains(b.String(), "roster exceeds local display limit") || strings.Contains(b.String(), "3/4 reported") {
		t.Fatal(b.String())
	}
}

func BenchmarkInputEvidenceRender16(b *testing.B) {
	modules := make([]map[string]any, 16)
	for i := range modules {
		modules[i] = map[string]any{"name": fmt.Sprintf("module%d", i), "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)}
	}
	status := fixtureInputView(b, `"2026-12-19T09:00:30Z"`, modules)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		renderInputSummary(io.Discard, status)
	}
}

func TestInputEvidenceQualityAndWidth(t *testing.T) {
	for _, state := range []string{"reported", "missing", "truncated", "unavailable", "stale", "inconsistent"} {
		t.Run(state, func(t *testing.T) {
			summary := map[string]any{"samples": 1, "reported": 0, "missing": 0, "truncated": 0, "unavailable": 0, "stale": 0, "inconsistent": 0, "last": state, "last_receipt": "2026-12-19T09:00:00Z"}
			summary[state] = 1
			sample, err := json.Marshal(summary)
			if err != nil {
				t.Fatal(err)
			}
			status := fixtureInputView(t, `"2026-12-19T09:00:30Z"`, []map[string]any{{"name": "module", "enabled": true, "input_summary": json.RawMessage(sample)}})
			var b strings.Builder
			renderInputSummary(&b, status)
			if !strings.Contains(b.String(), "last input: "+state) || !strings.Contains(b.String(), "receipt age at engine snapshot: 30s") {
				t.Fatal(b.String())
			}
		})
	}
	const large = `{"samples":9007199254740991,"reported":9007199254740991,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,"last":"reported","last_receipt":"2026-12-19T09:00:00Z"}`
	status := fixtureInputView(t, `"2026-12-19T09:00:30Z"`, []map[string]any{{"name": "fictional_long_module_name_for_display", "enabled": true, "input_summary": json.RawMessage(large)}})
	var b strings.Builder
	renderInputSummary(&b, status)
	if !strings.Contains(b.String(), "9007199254740991/9007199254740991 reported") {
		t.Fatal("exact number lost", b.String())
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if len(line) > 80 {
			t.Fatal("overwide evidence line", line)
		}
	}
}
