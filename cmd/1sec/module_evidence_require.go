package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Only these exact catalog identifiers and paths are accepted. Resolve
// each requested key before consuming stdin. Never echo unrecognized text.
type evidenceRequirements map[string]bool

const savedMonitorPath = "runtime_watcher.process_monitor."
const savedKernelPath = savedMonitorPath + "kernel_events."

func knownEvidencePath(path string) bool {
	name, key, nested := strings.Cut(path, ".")
	if !nested {
		for _, m := range allModules {
			if name == m.Name {
				return true
			}
		}
		return false
	}
	if slices.Contains(evidenceSections[name], key) {
		return true
	}
	field, ok := strings.CutPrefix(path, savedMonitorPath)
	if !ok {
		return false
	}
	fields := savedMonitorFields
	if sub, kernel := strings.CutPrefix(field, "kernel_events."); kernel {
		fields, field = savedKernelFields, sub
	}
	for _, m := range fields {
		if m.Key == field {
			return true
		}
	}
	return false
}

func (q *evidenceRequirements) add(key string) error {
	if *q == nil {
		*q = make(evidenceRequirements)
	}
	if key == "all-enabled" {
		for _, m := range allModules {
			(*q)[m.Name] = true
		}
		return nil
	}
	if !knownEvidencePath(key) {
		return errors.New("unknown saved module requirement")
	}
	(*q)[key] = true
	return nil
}

// Missing and disabled rows have no readable sections or metric values.
// A reported number can be zero, stale or a default.
func (q evidenceRequirements) check(r *moduleEvidenceReport, side string) error {
	if q == nil {
		return nil
	}
	var problems strings.Builder
	missing := func(path, why string) {
		fmt.Fprintf(&problems, "\n  %s (%s)", path, why)
	}
	for _, row := range r.Modules {
		blocked := row.Status == "Missing" || row.Status == "Disabled"
		if q[row.Name] && blocked {
			missing(row.Name, row.Status)
		}
		for _, section := range evidenceSections[row.Name] {
			if !q[row.Name+"."+section] {
				continue
			}
			if blocked {
				missing(row.Name+"."+section, row.Status)
			} else if state := row.sectionState(section); state != "readable" {
				missing(row.Name+"."+section, state)
			}
		}
	}
	checkFields := func(prefix string, source evidenceSource) {
		for _, m := range source.Metrics {
			if m.Value == nil && q[prefix+m.Key] {
				missing(prefix+m.Key, "absent or invalid")
			}
		}
	}
	checkFields(savedMonitorPath, r.Monitor)
	checkFields(savedKernelPath, r.Kernel)
	if problems.Len() != 0 {
		return fmt.Errorf("Missing required evidence in %s%s", side, problems.String())
	}
	return nil
}
