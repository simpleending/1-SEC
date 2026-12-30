package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Choose the human view after the existing read. Machine output and general
// field searches continue to use the original response.
func namedViewSnapshot(name string, data []byte, filter string, raw bool, columns int) (string, error) {
	if !raw {
		switch name {
		case "live":
			return liveSnapshot(data, filter)
		case "modules":
			if filter == "" || builtinModuleNames()[filter] {
				return moduleSnapshot(data, filter, columns)
			}
		}
	}
	return operatorSnapshot(data, filter, raw)
}

// Flattened field lists can hit the display limit before the final modules.
// Project one line per built-in, and show details for an exact catalog ID.
// Never use a description, host, file path or error from the wire as a label.
func moduleSnapshot(data []byte, id string, columns int) (string, error) {
	entries, err := decodeModuleEntries(data)
	if err != nil {
		return "", err
	}
	if id != "" {
		return moduleDetails(id, entries[strings.Map(inputFieldFold, id)], columns), nil
	}

	var rows []string
	present, enabled := 0, 0
	line := func(name, state, selected, parts, note string) {
		text := fmt.Sprintf("%-18s %-7s %s", name, state, selected)
		if columns == 0 || columns >= 44 {
			text = fmt.Sprintf("%-18s %-7s %-5s %s", name, state, selected, parts)
		}
		if note != "" && (columns == 0 || columns >= 70) {
			text = fmt.Sprintf("%-18s %-7s %-5s %-8s %s", name, state, selected, parts, note)
		}
		rows = append(rows, text)
	}
	line("Module", "Handler", "Data", "Sections", "Reported detail")
	for _, m := range allModules {
		entry, ok := entries[strings.Map(inputFieldFold, m.Name)]
		if !ok {
			line(m.Name, "missing", "-", "-", "")
			continue
		}
		present++
		if !*entry.Enabled {
			line(m.Name, "off", "-", "-", "")
			continue
		}
		enabled++
		state, _ := entry.handler()
		selected, _ := moduleInput(entry.Input)
		sections := evidenceBlock(entry.Evidence)
		keys := evidenceSections[m.Name]
		available := 0
		for _, k := range keys {
			if len(evidenceBlock(sections[k])) > 0 {
				available++
			}
		}
		parts := "-"
		if len(keys) != 0 {
			parts = fmt.Sprintf("%d/%d", available, len(keys))
		}
		var note string
		if columns == 0 || columns >= 70 {
			note, _ = entry.moduleInventory()
			if note == "" {
				note = moduleHighlight(m.Name, sections)
			}
		}
		line(m.Name, state, selected, parts, note)
	}

	summary := fmt.Sprintf("%d/%d listed, %d enabled", present, len(allModules), enabled)
	if extra := len(entries) - present; extra > 0 {
		summary += fmt.Sprintf(", %d outside catalog", extra)
	}
	rows = append([]string{summary}, rows...)
	if columns > 0 && columns < 44 {
		rows = append(rows, "Data = inputs, ? = unknown", "Details  --filter MODULE_ID")
	} else {
		rows = append(rows, "Data = selected inputs. ? = unknown.", "Sections = readable / mapped. - = N/A.", "Details  --filter MODULE_ID")
	}
	return strings.Join(rows, "\n"), nil
}

// These are statements in the reply, never a rating of the module. Choose
// known labels so even a large status payload fits one terminal row.
func moduleHighlight(name string, sections evidenceObject) string {
	if name == "runtime_watcher" {
		proc := evidenceBlock(sections["process_monitor"])
		switch state := evidenceState(proc, false); state {
		case "Stopped", "Not configured", "Starting":
			return "Monitor " + strings.ToLower(state)
		}
		if len(proc) > 0 {
			kernel := evidenceBlock(proc["kernel_events"])
			if state := evidenceState(kernel, true); state != "Observed" {
				return "Kernel " + strings.ToLower(state)
			}
			for _, check := range []struct {
				obj        evidenceObject
				key, label string
			}{
				{kernel, "loss_signals", "Loss signals"},
				{proc, "failed_polls", "Failed polls"},
				{proc, "dropped_starts", "Dropped starts"},
			} {
				if v := savedMetrics(check.obj, []evidenceMetric{{Key: check.key}})[0].Value; v != nil && *v > 0 {
					return moduleNotice(check.label, fmt.Sprint(*v))
				}
			}
			return "Monitor " + strings.ToLower(evidenceState(proc, false))
		}
	}
	keys := evidenceSections[name]
	if len(keys) == 0 {
		return "No mapped section"
	}
	var fallback string
	for _, key := range keys {
		obj := evidenceBlock(sections[key])
		if len(obj) == 0 {
			fallback = "Section unreadable"
			continue
		}
		if note := moduleSourceCaution(key, obj); note != "" {
			return note
		}
		if key == outcomeSection {
			s := savedOutcomes(obj)
			if s.State == "Reported" {
				for _, field := range []string{"contradictory", "unconfirmed", "pending", "rejected"} {
					for _, metric := range s.Metrics {
						if metric.Key == field && metric.Value != nil && *metric.Value > 0 {
							return moduleNotice(metric.Label, metric.Text())
						}
					}
				}
			}
			if fallback == "" || s.State == "Inconsistent" || s.State == "Partial" {
				fallback = "Outcomes " + strings.ToLower(s.State)
			}
			continue
		}
		for _, g := range moduleMeterGroups[key] {
			setting := moduleSetting(obj, g.gate)
			if fallback == "" {
				fallback = g.title + " " + setting
			}
			if setting != "on" {
				continue
			}
			for _, field := range g.fields {
				if label := moduleNotices[field.key]; label != "" {
					if count := moduleReading(obj, field.key); count != "?" && count != "0" {
						return moduleNotice(label, count)
					}
				}
			}
		}
	}
	return fallback
}

// Prefer one concrete reason to open a row over repeating the setting.
// The detail page retains every available reading, including exact counts.
var moduleNotices = map[string]string{
	"StaleMatches": "Stale matches", "NotSeen": "Unseen segments", "Stale": "Stale segments",
	"SchemaUnchecked": "Schema unchecked", "TokensUnchecked": "Tokens unchecked",
	"StaleDevices": "Stale devices", "UndatedDevices": "Undated devices", "AdvisoriesUnusable": "Unusable files",
	"Unverifiable": "Unverifiable", "Triggered": "Triggered", "Failures": "Failures",
	"Evicted": "Evicted", "Malformed": "Malformed", "SaveFailures": "Save failures",
	"UnknownAgentsObserved": "Unknown agents", "Unchecked": "Unchecked",
	"Rollback": "Rollbacks", "CertificatesExpired": "Expired certificates", "CertificatesUndated": "Undated certificates",
}

func moduleNotice(label, count string) string {
	if len(label)+1+len(count) > 27 {
		return label + " >0"
	}
	return label + " " + count
}

func moduleInput(raw json.RawMessage) (string, *monitorInputs) {
	var v monitorInputs
	if json.Unmarshal(raw, &v) != nil || !v.valid() {
		return "?", nil
	}
	switch {
	case *v.Samples == 0:
		return "none", &v
	case *v.Samples > *v.Reported:
		return "gaps", &v
	default:
		return "seen", &v
	}
}

// Configured comparison slots are distinct from individual input samples.
// Only these three built-ins currently supply an inventory denominator.
func (entry savedModuleEntry) moduleInventory() (string, []string) {
	var title string
	switch entry.Name {
	case "iot_shield":
		title = "Firmware"
	case "supply_chain":
		title = "Builds"
	case "data_poisoning":
		title = "Datasets"
	default:
		return "", nil
	}
	v, present, valid := readInputInventory(evidenceBlock(entry.Input)["inventory"])
	if !present {
		return "", nil
	}
	if !valid {
		return "Comparison unknown", []string{title + "  comparison unknown"}
	}
	// The validated split bounds the sum. Stale is a subset of unknown.
	check := *v.Different + *v.Unknown
	var note string
	if check > 0 {
		note = fmt.Sprintf("%d/%d to check", check, *v.Expected)
		if len(note) > 27 {
			note = "Check expected items"
		}
	}
	rows := []string{
		fmt.Sprintf("%s  %d expected", title, *v.Expected),
		fmt.Sprintf("  Reported matches %d  Different %d", *v.ReportedMatches, *v.Different),
		fmt.Sprintf("  Unknown %d (including %d stale)", *v.Unknown, *v.Stale),
	}
	return note, rows
}

func moduleDetails(id string, entry savedModuleEntry, columns int) string {
	if entry.Enabled == nil {
		return id + "\nMissing from this reply."
	}
	if !*entry.Enabled {
		return id + "\nDisabled. Any prior readings are hidden."
	}
	state, activity := entry.handler()
	rows := []string{id, "Handler  " + state}
	if activity != nil {
		rows = append(rows, fmt.Sprintf("  Finished %d (including %d failed)  In flight %d", *activity.Finished, *activity.Failed, *activity.InFlight))
	}
	scope := moduleInputScopeFor(id)
	if scope != nil {
		rows = append(rows, "Input scope  "+scope.Summary)
	}
	rows = append(rows, moduleInputLines("Selected inputs", entry.Input)...)
	_, inventory := entry.moduleInventory()
	rows = append(rows, inventory...)
	sections := evidenceBlock(entry.Evidence)
	for _, key := range evidenceSections[id] {
		raw := sections[key]
		obj := evidenceBlock(raw)
		reason := sectionProblem(raw, obj)
		if sectionProblem(entry.Evidence, sections) == "invalid" {
			reason = "invalid parent"
		}
		if reason != "" {
			rows = append(rows, sectionLabel(key)+"  "+reason)
			continue
		}
		if note := moduleSourceCaution(key, obj); note != "" {
			rows = append(rows, note)
		}
		rows = append(rows, moduleSectionLines(key, obj, raw)...)
	}
	if len(evidenceSections[id]) == 0 {
		rows = append(rows, "No mapped detail section for this module.")
	}
	if scope != nil {
		rows = append(rows, "What counts  1sec modules info "+id)
	}
	rows = append(rows, "? = unknown. Counts alone cannot verify protection.")
	return moduleDetailText(rows, columns)
}

// Keep the selected module in view on a standard terminal. Pack adjacent
// indented readings within their own section. The outer frame still wraps
// a single long reading at the actual terminal width.
func moduleDetailText(rows []string, columns int) string {
	width := 92
	if columns > 0 {
		width = min(width, columns-1)
	}
	packed := make([]string, 0, len(rows))
	for _, line := range rows {
		i := len(packed) - 1
		if i >= 0 && strings.HasPrefix(line, "  ") && strings.HasPrefix(packed[i], "  ") && len(packed[i])+len(line)+3 <= width {
			packed[i] += "  |" + line
		} else {
			packed = append(packed, line)
		}
	}
	return strings.Join(packed, "\n")
}

func moduleInputLines(title string, raw json.RawMessage) []string {
	label, v := moduleInput(raw)
	if v == nil {
		return []string{title + "  unknown"}
	}
	if *v.Samples == 0 {
		return []string{title + "  no samples"}
	}
	unit := "samples"
	if *v.Samples == 1 {
		unit = "sample"
	}
	rows := []string{fmt.Sprintf("%s  %s  Last %s", title, label, v.Last),
		"  Received " + v.LastReceipt.UTC().Format("2006-01-02 15:04:05 UTC"),
		fmt.Sprintf("  %d %s  %d reported  %d with gaps", *v.Samples, unit, *v.Reported, *v.Samples-*v.Reported)}
	if gaps := v.gapCounts().Text(); gaps != "" {
		rows = append(rows, "  "+gaps)
	}
	return rows
}
