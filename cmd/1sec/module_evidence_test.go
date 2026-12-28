package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const sampleModuleEvidence = `{"total":6,"modules":[
 {"name":"PRIVATE","enabled":true,"description":"PRIVATE"},
 {"name":"runtime_watcher","enabled":true,"evidence":{
  "file_integrity":{"reason":"PRIVATE"},"process_monitor":{
   "state":"degraded","reason":"PRIVATE","last_poll":"PRIVATE","interval_seconds":3,"baseline":8,
   "tracked":9,"unreadable":1,"failed_polls":0,"observed_starts":13,"dropped_starts":2,"command_line_unknown":4,
   "kernel_events":{"state":"unavailable","reason":"PRIVATE","forks":0,"execs":7,"exits":6,"loss_signals":1,"extra_polls":2}
  }}},
 {"name":"api_fortress","enabled":true,"evidence":{"PRIVATE":{"details":1},"request_checks":{"PRIVATE":true},"response_header_inputs":{},"enforcement_outcomes":{"count":0}}},
 {"name":"cloud_posture","enabled":true,"evidence":{"process_monitor":{"state":"observed"}}},
 {"name":"data_poisoning","enabled":false,"evidence":{"dataset_lineage":{"sources":4}}},
 {"name":"network_guardian","enabled":true,"evidence":{"PRIVATE":{"reason":"PRIVATE"},"threat_intelligence":[]}}
]}`

func TestModuleEvidenceFormats(t *testing.T) {
	r, err := readModuleEvidence(strings.NewReader(sampleModuleEvidence))
	if err != nil || len(r.Modules) != 16 || r.Received != 5 || r.WithDetails != 2 || r.Outside != 1 || r.Disabled != 1 {
		t.Fatal(r, err)
	}
	if r.Monitor.State != "Degraded" || r.Kernel.State != "Unavailable" {
		t.Fatal(r.Monitor, r.Kernel)
	}
	for i, row := range r.Modules {
		if row.Name != allModules[i].Name || row.Sections == nil {
			t.Fatal(row)
		}
		expected := map[string]string{"api_fortress": "Present", "runtime_watcher": "Present", "data_poisoning": "Disabled", "network_guardian": "No details", "cloud_posture": "No mapping"}[row.Name]
		if expected == "" {
			expected = "Missing"
		}
		if row.Status != expected {
			t.Fatal(row)
		}
		if row.Name == "api_fortress" && strings.Join(row.Sections, ",") != "request_checks,enforcement_outcomes" {
			t.Fatal(row)
		}
		if row.Name == "runtime_watcher" && strings.Join(row.Sections, ",") != "process_monitor,file_integrity" {
			t.Fatal(row)
		}
		if expected != "Present" && len(row.Sections) > 0 {
			t.Fatal(row)
		}
	}
	for i, source := range []evidenceSource{r.Monitor, r.Kernel} {
		counts := [][]string{{"3", "9", "13", "2", "0", "1", "4", "8"}, {"0", "7", "6", "1", "2"}}[i]
		if len(source.Metrics) != len(counts) {
			t.Fatal(source)
		}
		for j, m := range source.Metrics {
			gap := slices.Contains([]string{"unreadable", "command_line_unknown", "dropped_starts", "loss_signals"}, m.Key)
			if m.Text() != counts[j] || m.Gap() != gap {
				t.Fatal(m)
			}
		}
	}
	for _, mode := range []string{"table", "html", "json"} {
		var out bytes.Buffer
		args := []string{"--format", mode, "--output", "-"}
		err := runModuleEvidence(args, strings.NewReader(sampleModuleEvidence), &out)
		s := out.String()
		if err != nil || strings.Contains(s, "PRIVATE") || strings.Contains(s, "last_poll") || strings.Contains(s, "dataset_lineage") {
			t.Fatal(mode, err)
		}
		for _, m := range allModules {
			if strings.Count(s, m.Name) != 1 {
				t.Fatal(mode, m.Name)
			}
		}
		for _, label := range []string{"Loss signals", "Extra polls", "Observed starts", "Degraded", "Unavailable"} {
			if !strings.Contains(s, label) {
				t.Fatal(mode, label)
			}
		}
		if mode == "html" {
			checkSavedBrand(t, s)
			if strings.Contains(s, "<script") || strings.Count(s, "<dd") != 13 || !strings.Contains(s, `href="#runtime"`) {
				t.Fatal("unexpected HTML")
			}
		}
		if mode == "json" {
			var again moduleEvidenceReport
			if json.Unmarshal(out.Bytes(), &again) != nil || !reflect.DeepEqual(r, again) {
				t.Fatal("JSON differs from report")
			}
		}
		if runModuleEvidence(args, strings.NewReader(sampleModuleEvidence), io.Discard) != nil {
			t.Fatal(mode)
		}
		if runModuleEvidence(args, strings.NewReader(sampleModuleEvidence), brokenEvidenceWriter{}) == nil {
			t.Fatal("write failure lost", mode)
		}
	}
}

type brokenEvidenceWriter struct{}

func (brokenEvidenceWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestModuleEvidenceStateAndCounts(t *testing.T) {
	for _, pair := range []struct{ wire, monitor, kernel string }{
		{"starting", "Starting", "Starting"}, {"observed", "Observed", "Observed"}, {"stopped", "Stopped", "Stopped"},
		{"degraded", "Degraded", "Degraded"}, {"unavailable", "Unknown", "Unavailable"}, {"not_configured", "Not configured", "Unknown"},
		{"PRIVATE", "Unknown", "Unknown"},
	} {
		obj := evidenceBlock([]byte(fmt.Sprintf(`{"state":%q}`, pair.wire)))
		if evidenceState(obj, false) != pair.monitor || evidenceState(obj, true) != pair.kernel {
			t.Fatal(pair)
		}
	}
	for _, raw := range []string{`null`, `{}`, `false`, `[]`, `{"state":"observed"}`, `{"state":"starting","kernel_events":null}`} {
		var r moduleEvidenceReport
		r.runtimeEvidence(evidenceBlock([]byte(raw)))
		if r.Kernel.State != "Not reported" {
			t.Fatal(r)
		}
		for _, src := range []evidenceSource{r.Monitor, r.Kernel} {
			for _, m := range src.Metrics {
				if m.Value != nil || m.Text() != "—" || m.Gap() {
					t.Fatal(m)
				}
			}
		}
	}
	var r moduleEvidenceReport
	r.runtimeEvidence(evidenceBlock([]byte(`{
  "state":"PRIVATE","interval_seconds":61,"failed_polls":-1,"baseline":null,"tracked":"5",
  "observed_starts":18446744073709551615,"unreadable":0.5,"dropped_starts":false,
  "command_line_unknown":18446744073709551616,"kernel_events":{"state":"observed","forks":0,"loss_signals":{}}
 }`)))
	if r.Monitor.State != "Unknown" || r.Kernel.State != "Observed" || r.Kernel.Metrics[0].Text() != "0" || r.Kernel.Metrics[3].Value != nil {
		t.Fatal(r)
	}
	for _, m := range r.Monitor.Metrics {
		if m.Key == "observed_starts" {
			if m.Text() != "18446744073709551615" {
				t.Fatal(m)
			}
		} else if m.Value != nil {
			t.Fatal(m)
		}
	}
	disabled := strings.Replace(sampleModuleEvidence, `"runtime_watcher","enabled":true`, `"runtime_watcher","enabled":false`, 1)
	r, err := readModuleEvidence(strings.NewReader(disabled))
	if err != nil || r.Kernel.State != "Not reported" || r.Monitor.State != "Not reported" || r.Monitor.Metrics[0].Value != nil || r.Disabled != 2 {
		t.Fatal(r, err)
	}
}
func TestModuleEvidenceRoster(t *testing.T) {
	// Independent wire names, in arbitrary order. Only nonempty objects count.
	const fixture = `{
  "runtime_watcher":{"file_integrity":{"n":0},"process_monitor":{"state":"not_configured","tracked":0}},
  "ai_containment":{"role_policy":{"n":0}},
  "api_fortress":{"enforcement_outcomes":{"n":0},"request_checks":{"n":0},"response_header_inputs":{"n":0}},
  "auth_fortress":{"session_state":{"n":0}},
  "data_poisoning":{"dataset_lineage":{"n":0}},
  "deepfake_shield":{"content_credentials":{"n":0}},
  "identity_monitor":{"account_lifecycle":{"n":0}},
  "injection_shield":{"enforcement_outcomes":{"n":0}},
  "iot_shield":{"device_inventory":{"n":0}},
  "llm_firewall":{"enforcement_outcomes":{"n":0}},
  "network_guardian":{"segment_coverage":{"n":0},"threat_intelligence":{"n":0}},
  "quantum_crypto":{"cbom":{"n":0}},
  "ransomware":{"canaries":{"n":0}},
  "supply_chain":{"build_provenance":{"n":0}},
  "cloud_posture":{},"ai_analysis_engine":{}
 }`
	var wire map[string]evidenceObject
	if err := json.Unmarshal([]byte(fixture), &wire); err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	for k, v := range wire {
		entries = append(entries, map[string]any{"name": k, "enabled": true, "evidence": v})
	}
	var previous []byte
	for range 2 {
		doc, err := json.Marshal(map[string]any{"modules": entries, "total": len(entries)})
		if err != nil {
			t.Fatal(err)
		}
		r, err := readModuleEvidence(bytes.NewReader(doc))
		if err != nil || r.Received != 16 || r.WithDetails != 14 || r.Monitor.State != "Not configured" || r.Kernel.State != "Not reported" {
			t.Fatal(r, err)
		}
		for _, m := range r.Modules {
			if len(m.Sections) != len(wire[m.Name]) {
				t.Fatal(m)
			}
			for k := range wire[m.Name] {
				if !slices.Contains(m.Sections, k) {
					t.Fatal(m, k)
				}
			}
		}
		var out bytes.Buffer
		if err := r.write(&out, "html"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "no readable kernel section") {
			t.Fatal("absent kernel reporting needs context")
		}
		if previous != nil && !bytes.Equal(previous, out.Bytes()) {
			t.Fatal("input ordering changed output")
		}
		previous = out.Bytes()
		slices.Reverse(entries)
	}
}

func TestModuleEvidenceInput(t *testing.T) {
	const empty = `{"total":0,"modules":[]}`
	var rows []string
	for i := 0; i <= maxInputEvidenceModules; i++ {
		rows = append(rows, fmt.Sprintf(`{"name":"PRIVATE%d","enabled":false}`, i))
	}
	catalog, _ := json.Marshal(map[string]any{"total": len(allModules), "modules": allModules})
	for _, doc := range []string{"", empty + empty, `{"modules":[]}`, `{"total":0,"modules":null}`, `{"modules":[],"total":1}`,
		string(catalog), `{"total":0,"modules":[],"modules_total":0}`, `{"total":0,"modules":[],"status":"PRIVATE"}`,
		`{"total":1,"modules":[{"name":"PRIVATE","enabled":null}]}`, `{"total":1,"modules":[{"name":" runtime_watcher","enabled":false}]}`,
		strings.Replace(sampleModuleEvidence, "runtime_watcher", "Runtime_Watcher", 1),
		strings.Replace(sampleModuleEvidence, "api_fortress", "runtime_watcher", 1),
		strings.Replace(sampleModuleEvidence, `"forks":0`, `"FORKS":1,"forks":0`, 1),
		strings.Replace(sampleModuleEvidence, `"forks":0`, `"forks":1,"f\u006frks":0`, 1),
		strings.Replace(sampleModuleEvidence, "PRIVATE", "\xff", 1), empty + strings.Repeat(" ", operatorStatusLimit),
		fmt.Sprintf(`{"modules":[%s],"total":%d}`, strings.Join(rows, ","), len(rows)),
	} {
		var dst bytes.Buffer
		err := runModuleEvidence(nil, strings.NewReader(doc), &dst)
		if err == nil || dst.Len() > 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("accepted malformed input or leaked error, size %d", len(doc))
		}
	}
	r, err := readModuleEvidence(strings.NewReader(empty + strings.Repeat(" ", operatorStatusLimit-len(empty))))
	if err != nil || len(r.Modules) != 16 || r.Received != 0 || r.WithDetails != 0 || r.Monitor.State != "Not reported" {
		t.Fatal(r, err)
	}
	for _, args := range [][]string{{"--host", "PRIVATE"}, {"--format", "csv"}, {"--profile", "PRIVATE"}, {"--output"}, {"PRIVATE"}} {
		src := strings.NewReader(sampleModuleEvidence)
		if err := runModuleEvidence(args, src, io.Discard); err == nil || strings.Contains(err.Error(), "PRIVATE") || src.Len() != len(sampleModuleEvidence) {
			t.Fatal("expected rejection before read", args)
		}
	}
}

func TestModuleEvidenceFilesAndHelp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "new.json")
	args := []string{"--output", target, "--json"}
	if err := runModuleEvidence(args, strings.NewReader("bad"), io.Discard); err == nil {
		t.Fatal("missing error")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := runModuleEvidence(args, strings.NewReader(sampleModuleEvidence), io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := runModuleEvidence(args, strings.NewReader(`{"total":0,"modules":[]}`), io.Discard); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !json.Valid(got) || !bytes.Contains(got, []byte(`"received_builtins":5`)) {
		t.Fatal(err)
	}
	t.Setenv("NO_COLOR", "1")
	help := legacyStdout(t, func() { cmdHelp("modules") })
	if !strings.Contains(help, "1sec modules evidence --format html") || !strings.Contains(help, "/api/v1/modules") {
		t.Fatal("missing help")
	}
	for _, query := range []string{"process evidence", "kernel-evidence", "module_evidence"} {
		note := finderHelp(query, nil, []string{"runtime_watcher"})
		if !strings.Contains(strings.Join(strings.Fields(note), " "), "1sec modules evidence") {
			t.Fatal(note)
		}
	}
	t.Setenv("ONESEC_UPDATE_FILE", filepath.Join(dir, "reminder.json"))
	t.Setenv("ONESEC_NO_UPDATE", "0")
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	if err := (updateMemory{Launch: true, Latest: "v9999.0.0", Checked: now}).save(); err != nil {
		t.Fatal(err)
	}
	if updateNotice("modules", []string{"evidence"}, now, 90, false) != "" || !readUpdateMemory().Shown.IsZero() {
		t.Fatal("offline evidence changed reminder")
	}
}
