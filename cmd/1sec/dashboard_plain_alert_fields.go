package main

import "strings"

// Wide snapshots keep the succinct table only when each value fits without
// truncation or column drift. For non-ASCII use labeled rows: terminal cells
// do not necessarily equal Go's string-format padding width.
func plainAlertFitsTable(fields [4]string, width int) bool {
	if width < 62 {
		return false
	}
	widths := [4]int{8, 14, 16, width - 46}
	for i, value := range fields {
		if value == "" || len(value) > widths[i] {
			return false
		}
		for _, r := range value {
			if r < ' ' || r > '~' {
				return false
			}
		}
	}
	return true
}

// Plain snapshots are scrollable (unlike the height-bounded live panel).
// Emit wrapped fields directly, rather than collecting all alert rows twice.
// Only called after the display's existing 33x9 minimum-width guard.
func appendPlainAlertFields(fields [4]string, width int, emit func(string)) {
	names := [4]string{"Severity: ", "State: ", "Module: ", "Title: "}
	for i, value := range fields {
		// Reuse the existing display sanitizer with an unbounded cell budget;
		// wrapping below, not monitorFit ellipses, limits each output line.
		safe := monitorFit(value, int(^uint(0)>>1))
		if safe == "" {
			safe = "(empty)"
		}
		var row strings.Builder
		row.WriteString(names[i])
		used := len(names[i])
		for _, r := range safe {
			cells := 1
			if r > 126 {
				cells = 2
			}
			if used+cells > width {
				emit(row.String())
				row.Reset()
				row.WriteString("  ")
				used = 2
			}
			row.WriteRune(r)
			used += cells
		}
		emit(row.String())
	}
}
