package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Saved /api/v1/modules replies are not status snapshots. Only catalog names,
// known section titles, fixed state labels and typed counts reach renderers.
type moduleEvidenceReport struct {
	Modules     []moduleEvidenceRow `json:"modules"`
	Received    int                 `json:"received_builtins"`
	WithDetails int                 `json:"with_details"`
	Disabled    int                 `json:"disabled"`
	Outside     int                 `json:"outside_catalog"`
	Summary     evidenceSummary     `json:"section_summary"`
	Monitor     evidenceSource      `json:"process_monitor"`
	Kernel      evidenceSource      `json:"kernel_events"`
}

// The denominator only includes mappings for enabled built-ins in this reply.
// A section shared by multiple modules is counted once per module.
type evidenceSummary struct {
	Readable        int `json:"readable"`
	Total           int `json:"total"`
	ModulesWithGaps int `json:"modules_with_gaps"`
}

type evidenceGap struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

type moduleEvidenceRow struct {
	Name     string          `json:"name"`
	Status   string          `json:"status"`
	Sections []string        `json:"sections"`
	Gaps     []evidenceGap   `json:"section_gaps"`
	Outcomes *evidenceSource `json:"application_outcomes,omitempty"`
}

type evidenceSource struct {
	State   string           `json:"state"`
	Metrics []evidenceMetric `json:"metrics"`
}

type evidenceMetric struct {
	Key   string  `json:"key"`
	Label string  `json:"label"`
	Value *uint64 `json:"value"`
}

// Order within a module is fixed even if the wire order changes. A section
// can be present without supplying any measurements we understand.
var evidenceSections = map[string][]string{
	"network_guardian": {"threat_intelligence", "segment_coverage"},
	"api_fortress":     {"response_header_inputs", "request_checks", "enforcement_outcomes"},
	"iot_shield":       {"device_inventory"},
	"injection_shield": {"enforcement_outcomes"},
	"supply_chain":     {"build_provenance"},
	"ransomware":       {"canaries"},
	"auth_fortress":    {"session_state", "sign_in_history", "leaked_passwords"},
	"deepfake_shield":  {"content_credentials", "mail_checks"},
	"identity_monitor": {"account_lifecycle", "service_account_memory"},
	"llm_firewall":     {"chat_check", "enforcement_outcomes"},
	"ai_containment":   {"role_policy"},
	"data_poisoning":   {"dataset_lineage", "model_files", "model_outputs", "tracked_names"},
	"quantum_crypto":   {"cbom", "scan"},
	"runtime_watcher":  {"process_monitor", "file_integrity"},
}

type evidenceObject map[string]json.RawMessage

func evidenceBlock(raw json.RawMessage) evidenceObject {
	if len(raw) == 0 {
		return nil
	}
	var obj evidenceObject
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return obj
}

// RawMessage contains a single JSON value from the already validated document.
// The names come from the catalog, never from unrecognized input keys.
func sectionProblem(raw json.RawMessage, obj evidenceObject) string {
	switch {
	case len(raw) == 0:
		return "absent"
	case string(raw) == "null":
		return "null"
	case obj == nil:
		return "invalid"
	case len(obj) == 0:
		return "empty"
	default:
		return ""
	}
}

// Keep saved field names and display order identical for single replies,
// comparisons and requested paths. A reply always owns its metric values.
var savedMonitorFields = []evidenceMetric{
	{Key: "interval_seconds", Label: "Poll interval (s)"},
	{Key: "tracked", Label: "Tracked"},
	{Key: "observed_starts", Label: "Observed starts"},
	{Key: "dropped_starts", Label: "Dropped starts"},
	{Key: "failed_polls", Label: "Failed polls"},
	{Key: "unreadable", Label: "Unreadable at last poll"},
	{Key: "command_line_unknown", Label: "Command line unknown"},
	{Key: "baseline", Label: "Running at startup"},
}

var savedKernelFields = []evidenceMetric{
	{Key: "forks", Label: "Forks"},
	{Key: "execs", Label: "Execs"},
	{Key: "exits", Label: "Exits"},
	{Key: "loss_signals", Label: "Loss signals"},
	{Key: "extra_polls", Label: "Extra polls"},
}

// Absent or invalid numbers stay nil. Avoid asking the JSON decoder to
// parse an empty input for every field that was left out of a snapshot.
func savedMetrics(obj evidenceObject, fields []evidenceMetric) []evidenceMetric {
	metrics := make([]evidenceMetric, len(fields))
	copy(metrics, fields)
	for i := range metrics {
		m := &metrics[i]
		raw := obj[m.Key]
		if len(raw) == 0 {
			continue
		}
		if json.Unmarshal(raw, &m.Value) != nil || (m.Key == "interval_seconds" && m.Value != nil && (*m.Value == 0 || *m.Value > 60)) {
			m.Value = nil
		}
	}
	return metrics
}

func evidenceState(obj evidenceObject, kernel bool) string {
	if len(obj) == 0 {
		return "Not reported"
	}
	var state string
	if json.Unmarshal(obj["state"], &state) == nil {
		switch state {
		case "observed":
			return "Observed"
		case "degraded":
			return "Degraded"
		case "starting":
			return "Starting"
		case "stopped":
			return "Stopped"
		case "not_configured":
			if !kernel {
				return "Not configured"
			}
		case "unavailable":
			if kernel {
				return "Unavailable"
			}
		}
	}
	return "Unknown"
}

func (r *moduleEvidenceReport) runtimeEvidence(process evidenceObject) {
	kernel := evidenceBlock(process["kernel_events"])
	// The monitor state includes kernel degradation. It is NOT the state of polling alone.
	r.Monitor.State = evidenceState(process, false)
	r.Monitor.Metrics = savedMetrics(process, savedMonitorFields)
	r.Kernel.State = evidenceState(kernel, true)
	r.Kernel.Metrics = savedMetrics(kernel, savedKernelFields)
}

type savedModuleEntry struct {
	monitorModule
	Evidence json.RawMessage `json:"evidence"`
}

// The Modules view and the saved reply reader share validation. Keep the
// wider dashboard transport budget separate from the saved file limit.
func decodeModuleEntries(data []byte) (map[string]savedModuleEntry, error) {
	var input struct {
		Modules      []savedModuleEntry `json:"modules"`
		Total        *int               `json:"total"`
		Status       json.RawMessage    `json:"status"`
		ModulesTotal json.RawMessage    `json:"modules_total"`
	}
	if !utf8.Valid(data) || !unambiguousInputs(data) ||
		json.Unmarshal(data, &input) != nil || input.Modules == nil || input.Total == nil || *input.Total != len(input.Modules) ||
		*input.Total > maxInputEvidenceModules || input.Status != nil || input.ModulesTotal != nil {
		return nil, errModuleEnvelope
	}
	entries := make(map[string]savedModuleEntry, len(input.Modules))
	for _, m := range input.Modules {
		if m.Name == "" || m.Name != strings.TrimSpace(m.Name) || m.Enabled == nil {
			return nil, errors.New("expected module names and enabled flags from /api/v1/modules, not the CLI catalog")
		}
		key := strings.Map(inputFieldFold, m.Name)
		if _, ok := entries[key]; ok {
			return nil, errors.New("duplicate module name")
		}
		entries[key] = m
	}
	for _, m := range allModules {
		if entry, ok := entries[strings.Map(inputFieldFold, m.Name)]; ok && entry.Name != m.Name {
			return nil, errors.New("expected exact built-in module identifiers")
		}
	}
	return entries, nil
}

var errModuleEnvelope = errors.New("expected a modules reply with a matching total and unambiguous fields")

func readModuleEvidence(src io.Reader) (moduleEvidenceReport, error) {
	var r moduleEvidenceReport
	data, err := io.ReadAll(io.LimitReader(src, operatorStatusLimit+1))
	if err != nil || len(data) > operatorStatusLimit {
		data = nil
	}
	entries, err := decodeModuleEntries(data)
	if err == errModuleEnvelope {
		return r, fmt.Errorf("expected one saved /api/v1/modules reply with a matching total (up to %d bytes and %d modules)", operatorStatusLimit, maxInputEvidenceModules)
	}
	if err != nil {
		return r, err
	}
	var process evidenceObject
	for _, m := range allModules {
		row := moduleEvidenceRow{Name: m.Name, Status: "Missing", Sections: []string{}, Gaps: []evidenceGap{}}
		entry, ok := entries[strings.Map(inputFieldFold, m.Name)]
		if ok {
			r.Received++
			if !*entry.Enabled {
				row.Status = "Disabled"
				r.Disabled++
			} else {
				row.Status = "No details"
				if len(evidenceSections[m.Name]) == 0 {
					row.Status = "No mapping"
				}
				obj := evidenceBlock(entry.Evidence)
				parentInvalid := sectionProblem(entry.Evidence, obj) == "invalid"
				for _, k := range evidenceSections[m.Name] {
					section := evidenceBlock(obj[k])
					reason := sectionProblem(obj[k], section)
					if parentInvalid {
						reason = "invalid_parent"
					}
					if reason != "" {
						row.Gaps = append(row.Gaps, evidenceGap{k, reason})
						continue
					}
					row.Sections = append(row.Sections, k)
					if k == outcomeSection {
						row.Outcomes = savedOutcomes(section)
					}
					if m.Name == "runtime_watcher" && k == "process_monitor" {
						process = section
					}
				}
				r.Summary.Readable += len(row.Sections)
				r.Summary.Total += len(row.Sections) + len(row.Gaps)
				if len(row.Gaps) > 0 {
					r.Summary.ModulesWithGaps++
				}
				if len(row.Sections) > 0 {
					row.Status = "Present"
					r.WithDetails++
				}
			}
		}
		r.Modules = append(r.Modules, row)
	}
	r.Outside = len(entries) - r.Received
	r.runtimeEvidence(process)
	return r, nil
}
