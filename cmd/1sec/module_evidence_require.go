package main

import (
	"errors"
	"fmt"
	"maps"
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
	if field, ok := strings.CutPrefix(key, outcomeSection+"."); ok && slices.Contains(evidenceSections[name], outcomeSection) {
		return slices.ContainsFunc(savedOutcomeFields, func(m evidenceMetric) bool { return m.Key == field })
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
	if key == "all-sections" {
		for name, sections := range evidenceSections {
			for _, section := range sections {
				(*q)[name+"."+section] = true
			}
		}
		return nil
	}
	if key != requireBaselineKey && !knownEvidencePath(key) {
		return errors.New("unknown saved module requirement")
	}
	(*q)[key] = true
	return nil
}

const requireBaselineKey = "keep-baseline"

// Derive requirements only from normalized built-in rows. A gain elsewhere
// cannot replace a missing row, readable section or reported numeric field.
func (q evidenceRequirements) checkCandidate(baseline, candidate *moduleEvidenceReport) error {
	if !q[requireBaselineKey] {
		return q.check(candidate, "candidate reply")
	}
	if baseline.Received == baseline.Disabled {
		return errors.New("--require keep-baseline needs at least one enabled built-in module in the baseline")
	}
	want := maps.Clone(q)
	for _, row := range baseline.Modules {
		if !row.reportedEnabled() {
			continue
		}
		want[row.Name] = true
		for _, key := range row.Sections {
			want[row.Name+"."+key] = true
		}
	}
	keepFields := func(prefix string, source evidenceSource) {
		for _, field := range source.Metrics {
			if field.Value != nil {
				want[prefix+field.Key] = true
			}
		}
	}
	for _, row := range baseline.ApplicationRows() {
		keepFields(row.Name+"."+outcomeSection+".", *row.Outcomes)
	}
	keepFields(savedMonitorPath, baseline.Monitor)
	keepFields(savedKernelPath, baseline.Kernel)
	return want.check(candidate, "candidate reply")
}

func (row moduleEvidenceRow) reportedEnabled() bool {
	return row.Status != "Missing" && row.Status != "Disabled"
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
		blocked := !row.reportedEnabled()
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
	for _, row := range r.Modules {
		if !slices.Contains(evidenceSections[row.Name], outcomeSection) {
			continue
		}
		source := row.Outcomes
		if source == nil {
			source = &evidenceSource{Metrics: savedOutcomeFields}
		}
		checkFields(row.Name+"."+outcomeSection+".", *source)
	}
	checkFields(savedMonitorPath, r.Monitor)
	checkFields(savedKernelPath, r.Kernel)
	if problems.Len() != 0 {
		return fmt.Errorf("Missing required evidence in %s%s", side, problems.String())
	}
	return nil
}
