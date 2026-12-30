package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const exampleModuleInput = `{"samples":7,"reported":5,"missing":1,"truncated":0,"unavailable":0,"stale":1,"inconsistent":0,"last":"stale","last_receipt":"2026-04-01T10:00:00Z"}`

func moduleExample(id, sections string) string {
	return fmt.Sprintf(`{"name":%q,"description":"example-private","enabled":true,"activity":{"events_handled":22,"events_failed":2,"in_flight":1,"state":"working"},"input_summary":%s,"evidence":%s}`, id, exampleModuleInput, sections)
}

func exampleEnvelope(rows ...string) []byte {
	return []byte(fmt.Sprintf(`{"total":%d,"modules":[%s]}`, len(rows), strings.Join(rows, ",")))
}

func TestModuleViewAllBuiltins(t *testing.T) {
	tests := []struct{ id, sections, want string }{
		{"network_guardian", `{"threat_intelligence":{"Enabled":true,"Matches":21},"segment_coverage":{"Enabled":true,"NotSeen":7}}`, "Unseen 7"},
		{"api_fortress", `{"response_header_inputs":` + exampleModuleInput + `,"request_checks":{"SchemaEnabled":true,"SchemaUnchecked":9,"TokensEnabled":false},"enforcement_outcomes":` + reportedOutcomes + `}`, "Unchecked 9"},
		{"iot_shield", `{"device_inventory":{"Configured":true,"StaleDevices":12,"AdvisoriesConfigured":true,"AdvisoriesUnusable":3,"Rows":[{"Name":"example-private"}]}}`, "Stale 12"},
		{"injection_shield", `{"enforcement_outcomes":` + reportedOutcomes + `}`, "Reported blocked 5"},
		{"supply_chain", `{"build_provenance":{"Enabled":true,"Unverifiable":3}}`, "Unverifiable 3"},
		{"ransomware", `{"canaries":{"Enabled":true,"Deployed":2,"Paths":["example-private"]}}`, "Deployed 2"},
		{"auth_fortress", `{"session_state":{"Enabled":true,"Evicted":2}}`, "Evicted 2"},
		{"deepfake_shield", `{"content_credentials":{"Enabled":true,"Malformed":7}}`, "Malformed 7"},
		{"identity_monitor", `{"account_lifecycle":{"Enabled":true,"SaveFailures":2,"StateError":"example-private"}}`, "Save failures 2"},
		{"llm_firewall", `{"enforcement_outcomes":` + reportedOutcomes + `}`, "Conflicting reports 1"},
		{"ai_containment", `{"role_policy":{"Enabled":true,"UnknownAgentsObserved":3}}`, "Unknown agents 3"},
		{"data_poisoning", `{"dataset_lineage":{"Enabled":true,"Unverifiable":6,"LastError":"example-private"}}`, "Unverifiable 6"},
		{"quantum_crypto", `{"cbom":{"Configured":true,"CertificatesUndated":6,"File":"example-private"}}`, "Undated certificates 6"},
		{"runtime_watcher", `{"process_monitor":{"state":"degraded","failed_polls":4,"kernel_events":{"state":"unavailable","loss_signals":3,"reason":"example-private"}},"file_integrity":{"polling":"observed","realtime":"stopped","polling_roots":2,"realtime_roots":1}}`, "Loss signals 3"},
		{"cloud_posture", `{"other":"example-private"}`, "No mapped detail section"},
		{"ai_analysis_engine", `{}`, "No mapped detail section"},
	}
	if len(tests) != 16 || len(tests) != len(allModules) {
		t.Fatal("catalog changed")
	}
	// Put the last listed module beyond the old 180-line limit.
	var rows []string
	for _, tc := range tests {
		rows = append(rows, moduleExample(tc.id, tc.sections))
	}
	data := exampleEnvelope(rows...)
	if old, err := operatorSnapshot(data, "", false); err != nil || !strings.Contains(old, "Display limited") || strings.Contains(old, tests[len(tests)-1].id) {
		t.Fatal("fixture no longer reproduces the clipping boundary")
	}
	for _, w := range []int{32, 33, 40, 43, 44, 55, 69, 70, 80, 96, 132, 240} {
		out, err := namedViewSnapshot("modules", data, "", false, w)
		if err != nil {
			t.Fatal(err)
		}
		frame := namedViewFrame("Modules", out, false, w)
		assertDisplayLines(t, frame, w)
		if strings.Contains(frame, "example-private") || !strings.Contains(frame, "16/16 listed, 16 enabled") || len(strings.Split(frame, "\n")) > 24 {
			t.Fatalf("width %d\n%s", w, frame)
		}
		last := -1
		for _, tc := range tests {
			pos := strings.Index(frame, tc.id)
			if pos <= last || strings.Count(frame, tc.id) != 1 || !strings.Contains(displayWords(frame), tc.id+" working gaps") {
				t.Fatalf("%s at %d\n%s", tc.id, w, frame)
			}
			last = pos
		}
		if w >= 70 && (!strings.Contains(frame, "Kernel unavailable") || !strings.Contains(frame, "Conflicting reports 1") || !strings.Contains(frame, "Schema unchecked 9") || !strings.Contains(frame, "Stale devices 12") || !strings.Contains(frame, "Unseen segments 7")) {
			t.Fatalf("missing overview at %d\n%s", w, frame)
		}
	}
	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			for _, w := range []int{32, 40, 69, 80, 100} {
				body, err := namedViewSnapshot("modules", data, tc.id, false, w)
				if err != nil {
					t.Fatal(err)
				}
				frame := namedViewFrame("Modules", body, false, w)
				assertDisplayLines(t, frame, w)
				if w >= 80 && len(strings.Split(frame, "\n")) > 24 {
					t.Fatalf("detail too tall at %d\n%s", w, frame)
				}
				s := displayWords(frame)
				for _, want := range []string{tc.id, "22 (including 2 failed)", "7 samples 5 reported 2 with gaps", "missing 1, stale 1", tc.want} {
					if !strings.Contains(s, want) {
						t.Errorf("missing %q at %d\n%s", want, w, frame)
					}
				}
				if strings.Contains(frame, "example-private") {
					t.Fatal("unexpected detail")
				}
			}
		})
	}
}

func TestModuleViewPreservesOtherViews(t *testing.T) {
	raw := exampleEnvelope(moduleExample("api_fortress", `{"request_checks":{"SchemaEnabled":true,"SchemaChecked":11}}`))
	for _, tc := range []struct {
		view, filter string
		raw          bool
	}{
		{"modules", "SchemaChecked", false}, {"modules", "", true}, {"overview", "", false}, {"overview", "api_fortress", false}, {"live", "", true},
	} {
		want, err := operatorSnapshot(raw, tc.filter, tc.raw)
		got, err2 := namedViewSnapshot(tc.view, raw, tc.filter, tc.raw, 32)
		if err != nil || err2 != nil || got != want {
			t.Fatalf("changed %v %v %v", tc, err, err2)
		}
	}
	got, err := namedViewSnapshot("live", []byte(namedOneLive), "", false, 72)
	want, err2 := liveSnapshot([]byte(namedOneLive), "")
	if err != nil || err2 != nil || got != want {
		t.Fatal("live view changed")
	}
}

func TestModuleViewUnavailableData(t *testing.T) {
	sample := moduleExample("runtime_watcher", `{"process_monitor":{"state":"observed","observed_starts":27}}`)
	for _, tc := range []struct{ name, row, state, detail string }{
		{"disabled", strings.Replace(sample, `"enabled":true`, `"enabled":false`, 1), "off -", "Disabled"},
		{"partial input", strings.Replace(sample, `"reported":5`, `"reported":null`, 1), "working ?", "Selected inputs unknown"},
		{"unbalanced", strings.Replace(sample, `"samples":7`, `"samples":5`, 1), "working ?", "Selected inputs unknown"},
		{"all absent", strings.Replace(sample, exampleModuleInput, "null", 1), "working ?", "Selected inputs unknown"},
		{"no samples", strings.Replace(sample, exampleModuleInput, `{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`, 1), "working none", "no samples"},
		{"no gaps", strings.Replace(sample, exampleModuleInput, `{"samples":1,"reported":1,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,"last":"reported","last_receipt":"2026-04-02T12:02:00Z"}`, 1), "working seen", "1 sample 1 reported"},
		{"invalid activity", strings.Replace(sample, `"events_failed":2`, `"events_failed":27`, 1), "unknown gaps", "Handler unknown"},
		{"missing section", sample, "working gaps", "File integrity absent"},
		{"malformed parent", moduleExample("runtime_watcher", `["example-private"]`), "working gaps", "Process monitor invalid parent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := exampleEnvelope(tc.row)
			summary, err := namedViewSnapshot("modules", data, "", false, 80)
			if err != nil || !strings.Contains(displayWords(summary), "runtime_watcher "+tc.state) {
				t.Fatal(err, summary)
			}
			detail, err := namedViewSnapshot("modules", data, "runtime_watcher", false, 80)
			if err != nil || !strings.Contains(displayWords(detail), tc.detail) || strings.Contains(detail, "example-private") {
				t.Fatal(err, detail)
			}
			if tc.name == "disabled" && strings.Contains(detail, "27") {
				t.Fatal("disabled counts")
			}
		})
	}
	for _, data := range [][]byte{exampleEnvelope(), exampleEnvelope(moduleExample("example-private", `{}`))} {
		s, err := namedViewSnapshot("modules", data, "", false, 44)
		if err != nil || strings.Count(s, "missing") != 16 || strings.Contains(s, "example-private") {
			t.Fatal(err, s)
		}
		detail, err := namedViewSnapshot("modules", data, "runtime_watcher", false, 32)
		if err != nil || !strings.Contains(detail, "Missing from this reply") {
			t.Fatal(err, detail)
		}
	}
	for _, bad := range [][]byte{
		exampleEnvelope(sample, sample), exampleEnvelope(strings.Replace(sample, "runtime_watcher", "Runtime_Watcher", 1)),
		[]byte(`{"modules":[],"total":1}`), []byte(`{"modules":[],"total":0,"TOTAL":0}`),
		[]byte(`{"modules":[],"modules_total":0}`), []byte(`[]`), []byte(`null`),
		exampleEnvelope(`{"name":"example-private","enabled":null}`),
	} {
		if value, err := namedViewSnapshot("modules", bad, "", false, 80); err == nil || value != "" || strings.Contains(err.Error(), "example-private") {
			t.Fatal("ambiguous modules reply")
		}
	}
}

func TestModuleViewTypedValues(t *testing.T) {
	for key, groups := range moduleMeterGroups {
		t.Run(key, func(t *testing.T) {
			for _, g := range groups {
				obj := evidenceObject{g.gate: json.RawMessage("true")}
				for i, m := range g.fields {
					obj[m.key] = json.RawMessage(fmt.Sprint(100 + i))
				}
				details := displayWords(strings.Join(moduleSectionLines(key, obj, nil), "\n"))
				for i, m := range g.fields {
					if !strings.Contains(details, fmt.Sprintf("%s %d", m.label, 100+i)) {
						t.Fatal(key, m.label, details)
					}
				}
				for _, gate := range []string{`"true"`, "null", "false", "2"} {
					obj[g.gate] = json.RawMessage(gate)
					s := strings.Join(moduleSectionLines(key, obj, nil), "\n")
					if strings.Contains(s, "100") {
						t.Fatal("hidden measurement", key, gate)
					}
				}
			}
		})
	}
	for raw, want := range map[string]string{"3": "3", "-1": "?", `"3"`: "?", "null": "?", "1.5": "?", "true": "?", "9223372036854775807": "9223372036854775807", "9223372036854775808": "?"} {
		if got := moduleReading(evidenceObject{"value": json.RawMessage(raw)}, "value"); got != want {
			t.Fatal(raw, got)
		}
	}
	for _, name := range []string{"api_fortress", "injection_shield", "llm_firewall"} {
		raw := outcomeReply(name, strings.Replace(reportedOutcomes, "17", "18", 1))
		s, err := namedViewSnapshot("modules", []byte(raw), name, false, 80)
		if err != nil || !strings.Contains(displayWords(s), "Application outcomes Inconsistent") || !strings.Contains(displayWords(s), "Reported blocked ?") || strings.Contains(s, "example-private") {
			t.Fatal(err, s)
		}
	}
}

func TestModuleViewLargeReadings(t *testing.T) {
	const maxU = "18446744073709551615"
	const maxI = "9223372036854775807"
	for _, tc := range []struct{ id, sections, headline, detail string }{
		{"runtime_watcher", `{"process_monitor":{"state":"observed","kernel_events":{"state":"observed","loss_signals":` + maxU + `}}}`, "Loss signals >0", maxU},
		{"iot_shield", `{"device_inventory":{"Configured":true,"StaleDevices":` + maxI + `}}`, "Stale devices >0", maxI},
		{"api_fortress", `{"enforcement_outcomes":{"enabled":true,"flagged":` + maxU + `,"blocked":0,"allowed":0,"pending":0,"contradictory":` + maxU + `,"unconfirmed":0,"untracked":0,"evicted":0,"rejected":0}}`, "Conflicting reports >0", maxU},
		{"runtime_watcher", `{"process_monitor":{"state":"observed","kernel_events":{"state":"observed","loss_signals":0},"failed_polls":9},"file_integrity":{"polling":"degraded","realtime":"observed","polling_unknown":3}}`, "Failed polls 9", "Unknown entries 3"},
		{"runtime_watcher", `{"process_monitor":{"state":"stopped","kernel_events":{"state":"observed"}}}`, "Monitor stopped", "Process monitor (overall) Stopped"},
		{"runtime_watcher", `{"process_monitor":{"state":"observed","kernel_events":{"state":"unknown_value"}},"file_integrity":{"polling":"example-private","realtime":"example-private"}}`, "Kernel unknown", "File polling Unknown"},
	} {
		data := exampleEnvelope(moduleExample(tc.id, tc.sections))
		for _, w := range []int{32, 44, 69, 70, 80, 96} {
			summary, err := namedViewSnapshot("modules", data, "", false, w)
			if err != nil || w >= 70 && !strings.Contains(summary, tc.headline) {
				t.Fatal(err, summary)
			}
			assertDisplayLines(t, namedViewFrame("Modules", summary, false, w), w)
			body, err := namedViewSnapshot("modules", data, tc.id, false, w)
			frame := namedViewFrame("Modules", body, false, w)
			if err != nil || !strings.Contains(displayWords(frame), tc.detail) || strings.Contains(frame, "example-private") {
				t.Fatal(err, tc, frame)
			}
			assertDisplayLines(t, frame, w)
		}
	}
}

func TestModuleViewSourceCautions(t *testing.T) {
	for _, tc := range []struct{ id, key, flag, field, want string }{
		{"data_poisoning", "dataset_lineage", "Enabled", "LastError", "Last check failed"},
		{"identity_monitor", "account_lifecycle", "Enabled", "StateError", "State file unavailable"},
		{"quantum_crypto", "cbom", "Configured", "LastError", "Last import failed"},
		{"iot_shield", "device_inventory", "AdvisoriesConfigured", "AdvisoryProblem", "Advisory issue"},
	} {
		for _, enabled := range []bool{true, false} {
			sections := fmt.Sprintf(`{%q:{%q:%t,%q:"example-private"}}`, tc.key, tc.flag, enabled, tc.field)
			row := strings.Replace(moduleExample(tc.id, sections), "2026-04-01T10:00:00Z", "2026-04-01T12:00:00+02:00", 1)
			for _, filter := range []string{"", tc.id} {
				text, err := namedViewSnapshot("modules", exampleEnvelope(row), filter, false, 80)
				if err != nil || strings.Contains(text, "example-private") || strings.Contains(text, tc.want) != enabled {
					t.Fatal(tc.id, err, text)
				}
				if filter != "" && !strings.Contains(text, "2026-04-01 10:00:00 UTC") {
					t.Fatal("receipt time", text)
				}
			}
		}
	}
	s, err := namedViewSnapshot("modules", exampleEnvelope(moduleExample("quantum_crypto", `{"cbom":{"Configured":true,"Stale":true}}`)), "quantum_crypto", false, 80)
	if err != nil || !strings.Contains(s, "Stale or undated") {
		t.Fatal(err, s)
	}
}

func TestModuleViewWireAndFileLimits(t *testing.T) {
	raw := exampleEnvelope(moduleExample("cloud_posture", `{"unmodeled":"`+strings.Repeat("k", operatorStatusLimit)+`"}`))
	if s, err := namedViewSnapshot("modules", raw, "cloud_posture", false, 80); err != nil || len(s) > 500 {
		t.Fatal(err, len(s))
	}
	if _, err := readModuleEvidence(strings.NewReader(string(raw))); err == nil {
		t.Fatal("file size limit changed")
	}
}

func TestModuleViewInventory(t *testing.T) {
	const valid = `{"expected":10,"reported_matches":5,"different":2,"unknown":3,"stale":1,"path":"example-private"}`
	for _, tc := range []struct{ id, title string }{
		{"iot_shield", "Firmware"}, {"supply_chain", "Builds"}, {"data_poisoning", "Datasets"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			for _, samples := range []string{
				exampleModuleInput,
				`{"samples":0,"reported":0,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0}`,
				`{"samples":"unknown"}`,
			} {
				raw := strings.TrimSuffix(samples, "}") + `,"inventory":` + valid + "}"
				body := exampleEnvelope(strings.Replace(moduleExample(tc.id, "{}"), exampleModuleInput, raw, 1))
				for _, w := range []int{32, 44, 70, 80, 132} {
					summary, err := namedViewSnapshot("modules", body, "", false, w)
					if err != nil || w >= 70 && !strings.Contains(summary, "5/10 to check") {
						t.Fatal(err, summary)
					}
					out, err := namedViewSnapshot("modules", body, tc.id, false, w)
					frame := namedViewFrame("Modules", out, false, w)
					assertDisplayLines(t, frame, w)
					if err != nil || strings.Contains(out, "example-private") {
						t.Fatal(err, out)
					}
					for _, want := range []string{tc.title + " 10 expected", "Reported matches 5", "Different 2", "Unknown 3 (including 1 stale)"} {
						if !strings.Contains(displayWords(frame), want) {
							t.Fatalf("%d %s\n%s", w, want, frame)
						}
					}
				}
			}
		})
	}
	for _, item := range []struct{ raw, expected, overview string }{
		{"null", "", ""},
		{"[]", "comparison unknown", "Comparison unknown"},
		{`{"expected":0,"reported_matches":0,"different":0,"unknown":0,"stale":0}`, "comparison unknown", "Comparison unknown"},
		{strings.Replace(valid, `"different":2`, `"different":3`, 1), "comparison unknown", "Comparison unknown"},
		{strings.Replace(valid, `"stale":1`, `"stale":4`, 1), "comparison unknown", "Comparison unknown"},
		{strings.Replace(valid, `"stale":1`, `"stale":null`, 1), "comparison unknown", "Comparison unknown"},
		{`{"expected":4,"reported_matches":4,"different":0,"unknown":0,"stale":0}`, "Reported matches 4", ""},
		{`{"expected":4096,"reported_matches":0,"different":0,"unknown":4096,"stale":4096}`, "Unknown 4096 (including 4096 stale)", "4096/4096 to check"},
	} {
		for _, name := range []string{"iot_shield", "api_fortress"} {
			input := `{"inventory":` + item.raw + "}"
			row := strings.Replace(moduleExample(name, "{}"), exampleModuleInput, input, 1)
			data := exampleEnvelope(row)
			s, err := namedViewSnapshot("modules", data, name, false, 80)
			h, err2 := namedViewSnapshot("modules", data, "", false, 80)
			if err != nil || err2 != nil {
				t.Fatal(err, err2)
			}
			if name == "api_fortress" || item.raw == "null" {
				if strings.Contains(s, "Firmware") || strings.Contains(s, "comparison unknown") || strings.Contains(h, "to check") {
					t.Fatal(s, h)
				}
				continue
			}
			if !strings.Contains(displayWords(s), item.expected) || !strings.Contains(h, item.overview) {
				t.Fatal(s, h)
			}
			if item.overview == "" && (strings.Contains(h, "to check") || strings.Contains(h, "Comparison unknown")) {
				t.Fatal(h)
			}
			off := exampleEnvelope(strings.Replace(row, `"enabled":true`, `"enabled":false`, 1))
			if hidden, err := namedViewSnapshot("modules", off, name, false, 80); err != nil || strings.Contains(hidden, "Firmware") {
				t.Fatal(err, hidden)
			}
		}
	}
}

func TestModuleViewInputReference(t *testing.T) {
	for _, m := range allModules {
		t.Run(m.Name, func(t *testing.T) {
			scope := moduleInputScopeFor(m.Name)
			if scope == nil {
				t.Fatal("no input reference for built-in")
			}
			for _, tc := range []struct {
				reply string
				want  string
				show  bool
			}{
				{`{"total":0,"modules":[]}`, "Missing from this reply", false},
				{`{"total":1,"modules":[{"name":"` + m.Name + `","enabled":false}]}`, "Disabled", false},
				{`{"total":1,"modules":[{"name":"` + m.Name + `","enabled":true,"input_summary":"example-private"}]}`, "Selected inputs  unknown", true},
				{string(exampleEnvelope(moduleExample(m.Name, `{}`))), "7 samples", true},
			} {
				s, err := namedViewSnapshot("modules", []byte(tc.reply), m.Name, false, 80)
				if err != nil || !strings.Contains(s, tc.want) || strings.Contains(s, "example-private") {
					t.Fatal(err, s)
				}
				for _, line := range []string{"Input scope  " + scope.Summary, "1sec modules info " + m.Name} {
					if strings.Contains(s, line) != tc.show {
						t.Fatal("scope visibility", s)
					}
				}
			}
		})
	}
}
