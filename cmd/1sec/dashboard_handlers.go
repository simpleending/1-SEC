package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Keep optional evidence separate. An older or malformed activity field must
// not invalidate status, input receipts or the independent alert totals.
type monitorModule struct {
	Name     string
	Enabled  *bool
	Input    json.RawMessage `json:"input_summary"`
	Activity json.RawMessage `json:"activity"`
}

type handlerReading struct {
	State    string  `json:"state"`
	Finished *uint64 `json:"events_handled"`
	Failed   *uint64 `json:"events_failed"`
	InFlight *int64  `json:"in_flight"`
}

// The engine supplies the state. Do not reconstruct it from the terminal
// clock. A failed call is also included in events_handled.
func (m monitorModule) handler() (string, *handlerReading) {
	var a handlerReading
	if m.Enabled == nil || json.Unmarshal(m.Activity, &a) != nil ||
		a.Finished == nil || a.Failed == nil || a.InFlight == nil ||
		*a.Failed > *a.Finished || *a.InFlight < 0 {
		return "unknown", nil
	}
	if a.State == "not_running" {
		if !*m.Enabled {
			return "off", &a
		}
		return "stopped", &a
	}
	if !*m.Enabled {
		return "unknown", nil
	}
	switch a.State {
	case "stuck":
		if *a.InFlight > 0 {
			return a.State, &a
		}
	case "failing":
		if *a.Failed > 0 {
			return a.State, &a
		}
	case "working", "quiet":
		if *a.Finished > *a.Failed || (a.State == "quiet" && *a.Finished == 0) {
			return a.State, &a
		}
	}
	return "unknown", nil
}

type handlerRow struct {
	name, state string
	reading     *handlerReading
}

type handlerReport struct {
	rows   []handlerRow
	counts map[string]int
}

func moduleHandlers(s monitorStatus) handlerReport {
	var r handlerReport
	if s.Modules == nil || len(s.Modules) > maxInputEvidenceModules {
		return r
	}
	_, counts := inputModuleLabels(s)
	entries := make(map[string]monitorModule, len(s.Modules))
	for _, m := range s.Modules {
		entries[m.Name] = m
	}
	r.counts = make(map[string]int)
	for _, builtin := range allModules {
		row := handlerRow{name: builtin.Name, state: "unknown"}
		if m, ok := entries[builtin.Name]; ok && counts[builtin.Name] == 1 {
			row.state, row.reading = m.handler()
		}
		r.counts[row.state]++
		r.rows = append(r.rows, row)
	}
	return r
}

func (r handlerReport) summary(width int) (string, bool) {
	c := r.counts
	if len(r.rows) == 0 || c["unknown"] == len(r.rows) {
		return "Built-in handlers unknown", true
	}
	issues := c["stuck"] + c["failing"] + c["stopped"]
	warn := issues+c["unknown"] > 0
	full := fmt.Sprintf("Handlers   %d stuck  %d failing  %d stopped  %d working  %d quiet  %d off  %d unknown",
		c["stuck"], c["failing"], c["stopped"], c["working"], c["quiet"], c["off"], c["unknown"])
	if width <= 0 || len(full) <= width {
		return full, warn
	}
	if !warn {
		wide := fmt.Sprintf("Handlers %d working %d quiet %d off", c["working"], c["quiet"], c["off"])
		if len(wide) <= width {
			return wide, false
		}
		return fmt.Sprintf("Handlers %d/%d working %d off", c["working"], len(r.rows), c["off"]), false
	}
	short := fmt.Sprintf("Handlers %d to check %d unknown", issues, c["unknown"])
	for _, state := range []string{"stuck", "failing", "stopped"} {
		for _, row := range r.rows {
			if row.state == state {
				detail := short + " | " + row.name + " " + state
				if len(detail) <= width {
					return detail, warn
				}
				return short, warn
			}
		}
	}
	return short, warn
}

func (r handlerReport) lines(width int) []string {
	if len(r.rows) == 0 || r.counts["unknown"] == len(r.rows) {
		return []string{"  Built-in handlers unknown"}
	}
	const columns = "  %-20s %-9s %12v %12v %11v"
	head := fmt.Sprintf(columns, "Module", "State", "Finished", "Failed", "In flight")
	if width > 0 && width < len(head) {
		summary, _ := r.summary(width)
		lines := []string{summary, "Counts in --once --full"}
		for _, row := range r.rows {
			lines = append(lines, fmt.Sprintf("  %-20s %s", row.name, row.state))
		}
		return lines
	}
	lines := []string{
		"  BUILT-IN HANDLERS  Since engine start. Finished includes failures.",
		"  Activity alone does not confirm detection or prevention.",
		head,
	}
	for _, row := range r.rows {
		a := row.reading
		if a == nil {
			lines = append(lines, fmt.Sprintf(columns, row.name, row.state, "?", "?", "?"))
			continue
		}
		line := fmt.Sprintf(columns, row.name, row.state, *a.Finished, *a.Failed, *a.InFlight)
		if width > 0 && len(line) > width {
			lines = append(lines, fmt.Sprintf("  %-20s %s", row.name, row.state),
				fmt.Sprintf("    Finished %d   Failed %d", *a.Finished, *a.Failed),
				fmt.Sprintf("    In flight %d", *a.InFlight))
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// The ordinary status command has already decoded this reply with UseNumber.
// Copy only the fields needed by the shared display, without another request.
func writeStatusHandlers(w io.Writer, modules []map[string]any) {
	var s monitorStatus
	if len(modules) <= maxInputEvidenceModules {
		s.Modules = make([]monitorModule, 0, len(modules))
		for _, mod := range modules {
			name, _ := mod["name"].(string)
			enabled, ok := mod["enabled"].(bool)
			m := monitorModule{Name: name}
			if ok {
				m.Enabled = &enabled
			}
			m.Activity, _ = json.Marshal(mod["activity"])
			s.Modules = append(s.Modules, m)
		}
	}
	fmt.Fprintln(w, strings.Join(moduleHandlers(s).lines(0), "\n"))
}
