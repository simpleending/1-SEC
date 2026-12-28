package main

import (
	"fmt"
	"strconv"
	"time"
)

// rustComponentStatusLabel presents only the engine's reported optional component
// state. It does not establish module capability, coverage, or detector health.
func rustComponentStatusLabel(state string) string {
	switch state {
	case "disabled":
		return "disabled"
	case "running":
		return "reported running"
	case "enabled_not_running":
		return "configured, not running"
	default:
		return "unknown"
	}
}

// The sidecar table receives two independent fields. A missing configuration
// flag cannot turn a reported process state into a health verdict.
type rustTableState struct {
	label, enabled string
	conflict       bool
}

func rustTableLabels(state string, rawEnabled any) rustTableState {
	r := rustTableState{label: rustComponentStatusLabel(state), enabled: "unknown"}
	if state == "stopped" {
		r.label = "reported stopped"
	}
	if enabled, known := rawEnabled.(bool); known {
		r.enabled = strconv.FormatBool(enabled)
		r.conflict = (state == "disabled" && enabled) ||
			(!enabled && (state == "running" || state == "enabled_not_running"))
		if r.conflict {
			r.label = "conflicting fields (" + r.label + ")"
		}
	}
	return r
}

// Keep the whole component state in the existing row. In particular, clipping
// "configured, not running" after the first word hides the useful distinction.
func (s monitorStatus) componentSummary(width int) string {
	count := s.moduleCount()
	enabled := count + " modules enabled"
	rust := "Rust " + rustComponentStatusLabel(s.Rust)
	uptime := ""
	if width >= 58 {
		up := "unknown"
		if s.Uptime != nil && *s.Uptime >= 0 && *s.Uptime <= 9223372036 {
			up = (time.Duration(*s.Uptime) * time.Second).String()
		}
		wide := "     " + enabled + "   |   up " + up + "   |   " + rust
		if len(wide) <= width {
			return wide
		}
		uptime = "  up " + up
	}

	fits := func() bool { return len(enabled)+len(uptime)+1+len(rust) <= width }
	if !fits() && s.Rust == "enabled_not_running" {
		rust = "Rust not running"
	}
	if !fits() {
		enabled = count + " enabled"
	}
	if !fits() {
		enabled = "On " + count
		if count == "unknown" || !fits() {
			enabled = "Enabled ?"
		}
	}
	return fmt.Sprintf("%-*s %s", width-len(rust)-1, enabled+uptime, rust)
}
