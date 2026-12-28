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
	Name     string        `json:"name"`
	Status   string        `json:"status"`
	Sections []string      `json:"sections"`
	Gaps     []evidenceGap `json:"section_gaps"`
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
	"auth_fortress":    {"session_state"},
	"deepfake_shield":  {"content_credentials"},
	"identity_monitor": {"account_lifecycle"},
	"llm_firewall":     {"enforcement_outcomes"},
	"ai_containment":   {"role_policy"},
	"data_poisoning":   {"dataset_lineage"},
	"quantum_crypto":   {"cbom"},
	"runtime_watcher":  {"process_monitor", "file_integrity"},
}

type evidenceObject map[string]json.RawMessage

func evidenceBlock(raw json.RawMessage) evidenceObject {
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

// An absent or malformed counter stays null. Do not discard the other
// measurements in that source, and never turn a decoding error into zero.
func (s *evidenceSource) add(obj evidenceObject, key, label string) {
	var n *uint64
	if json.Unmarshal(obj[key], &n) != nil || (key == "interval_seconds" && n != nil && (*n == 0 || *n > 60)) {
		n = nil
	}
	s.Metrics = append(s.Metrics, evidenceMetric{key, label, n})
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
	r.Monitor.add(process, "interval_seconds", "Poll interval (s)")
	r.Monitor.add(process, "tracked", "Tracked")
	r.Monitor.add(process, "observed_starts", "Observed starts")
	r.Monitor.add(process, "dropped_starts", "Dropped starts")
	r.Monitor.add(process, "failed_polls", "Failed polls")
	r.Monitor.add(process, "unreadable", "Unreadable at last poll")
	r.Monitor.add(process, "command_line_unknown", "Command line unknown")
	r.Monitor.add(process, "baseline", "Running at startup")
	r.Kernel.State = evidenceState(kernel, true)
	r.Kernel.add(kernel, "forks", "Forks")
	r.Kernel.add(kernel, "execs", "Execs")
	r.Kernel.add(kernel, "exits", "Exits")
	r.Kernel.add(kernel, "loss_signals", "Loss signals")
	r.Kernel.add(kernel, "extra_polls", "Extra polls")
}

type savedModuleEntry struct {
	Name     string          `json:"name"`
	Enabled  *bool           `json:"enabled"`
	Evidence json.RawMessage `json:"evidence"`
}

func readModuleEvidence(src io.Reader) (moduleEvidenceReport, error) {
	var r moduleEvidenceReport
	var input struct {
		Modules      []savedModuleEntry `json:"modules"`
		Total        *int               `json:"total"`
		Status       json.RawMessage    `json:"status"`
		ModulesTotal json.RawMessage    `json:"modules_total"`
	}
	data, err := io.ReadAll(io.LimitReader(src, operatorStatusLimit+1))
	if err != nil || len(data) > operatorStatusLimit || !utf8.Valid(data) || !unambiguousInputs(data) ||
		json.Unmarshal(data, &input) != nil || input.Modules == nil || input.Total == nil || *input.Total != len(input.Modules) ||
		*input.Total > maxInputEvidenceModules || input.Status != nil || input.ModulesTotal != nil {
		return r, fmt.Errorf("expected one saved /api/v1/modules reply with a matching total (up to %d bytes and %d modules)", operatorStatusLimit, maxInputEvidenceModules)
	}
	entries := make(map[string]savedModuleEntry, len(input.Modules))
	for _, m := range input.Modules {
		if m.Name == "" || m.Name != strings.TrimSpace(m.Name) || m.Enabled == nil {
			return r, errors.New("expected module names and enabled flags from /api/v1/modules, not the CLI catalog")
		}
		key := strings.Map(inputFieldFold, m.Name)
		if _, ok := entries[key]; ok {
			return r, errors.New("duplicate module name")
		}
		entries[key] = m
	}
	var process evidenceObject
	for _, m := range allModules {
		row := moduleEvidenceRow{Name: m.Name, Status: "Missing", Sections: []string{}, Gaps: []evidenceGap{}}
		entry, ok := entries[strings.Map(inputFieldFold, m.Name)]
		if ok {
			if entry.Name != m.Name {
				return r, errors.New("expected exact built-in module identifiers")
			}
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
