package runtime

import (
	"fmt"

	"github.com/1sec-project/1sec/internal/core"
)

// handleExternalFinding shows another tool's rule match under that tool's name.
// Anything below MEDIUM stays an event: those tools also log routine activity.
func (w *Watcher) handleExternalFinding(event *core.SecurityEvent) {
	rule := getStringDetail(event, "rule")
	if rule == "" || event.Severity < core.SeverityMedium {
		return
	}
	tool := getStringDetail(event, "reported_by")
	if tool == "" {
		tool = "another tool"
	}
	text := fmt.Sprintf("Reported by %s, not checked by 1-SEC. Rule: %s. Level: %s.", tool, truncate(rule, 200), truncate(getStringDetail(event, "vendor_level"), 40))
	for _, field := range []struct{ key, label string }{
		{"host_id", "Host"}, {"process_name", "Process"}, {"path", "Path"}, {"user", "User"}, {"techniques", "Techniques"},
	} {
		if v := getStringDetail(event, field.key); v != "" {
			text += fmt.Sprintf(" %s: %s.", field.label, truncate(v, 200))
		}
	}
	if line := getStringDetail(event, "command_line"); line != "" {
		text += " Command: " + truncate(shownCommandLine(event, line), 200)
	}
	w.raiseAlert(event, event.Severity, "Rule Match From Another Security Tool", text, "external_finding_match")
}
