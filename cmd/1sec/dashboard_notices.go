package main

import (
	"fmt"
	"strings"
	"time"
)

// Keep the reason and recovery guidance readable even at 33x9. A future
// timestamp cannot establish how long the last successful read has been stale.
func (f *monitorFrame) writeUnavailable(width int, full bool, line func(string, string)) {
	const warn = "1;33"
	if status := "STATUS UNAVAILABLE   " + f.failure; full || len(status) <= width {
		line(warn, status)
	} else {
		line(warn, "STATUS UNAVAILABLE")
		line(warn, f.failure)
	}
	switch {
	case f.last.IsZero():
		line("", "No successful status read yet.")
	case f.at.IsZero() || f.at.Before(f.last):
		line(warn, "STALE   last read age unknown")
	default:
		age := f.at.Sub(f.last).Truncate(time.Second).String() + " ago"
		label := "STALE   last read " + age
		if !full && len(label) > width {
			label = "STALE   " + age
		}
		line(warn, label)
	}
	const advice = "Check access and engine status."
	if text := "No current data. " + advice; full || len(text) <= width {
		line("", text)
	} else {
		line("", "No current data.")
		line("", advice)
	}
}

const partialPrefix = "PARTIAL   "

// Keep the affected section and both possible causes in the smallest
// one-line preview. The expanded and full views use the supplied wording.
func shortNotice(issue string, width int) string {
	if len(partialPrefix)+len(issue) <= width {
		return partialPrefix + issue
	}
	const prefix = "PARTIAL "
	if len(prefix)+len(issue) > width {
		section, reason, _ := strings.Cut(issue, " ")
		switch reason {
		case "incomplete":
			issue = section // The PARTIAL prefix already conveys this.
		case "incomplete or oversized response":
			issue = section + " read/size"
			if len(prefix)+len(issue)+len(" err") <= width {
				issue += " err"
			}
		case "invalid response":
			issue = section + " bad reply"
		case "connection failed":
			issue = section + " conn err"
		}
	}
	return monitorFit(prefix+issue, width)
}

// Reserve one line until the renderer knows how many rows are available.
// If some notices must be hidden, count only those absent from the preview.
func compactNotices(issues []string, width int) string {
	if len(issues) == 1 {
		return shortNotice(issues[0], width)
	}
	preview := partialPrefix + issues[0]
	for i := 1; i < len(issues); i++ {
		hidden := len(issues) - i
		suffix := fmt.Sprintf("  +%d more", hidden)
		if len(preview)+len(suffix) > width {
			suffix = fmt.Sprintf(" (+%d)", hidden)
			return shortNotice(issues[0], width-len(suffix)) + suffix
		}
		if i+1 == len(issues) || len(preview)+len("  /  ")+len(issues[i])+len(suffix) > width {
			return preview + suffix
		}
		preview += "  /  " + issues[i]
	}
	return preview
}

// Split sanitized text on spaces when possible and keep complete runes in
// unusually long words. The prefix is ASCII and width is at least 32.
func appendNotice(rows []string, prefix, value string, width int) []string {
	value = monitorFit(value, 2*len(value))
	for {
		remaining := width - len(prefix)
		space := -1
		cut := len(value)
		for i, r := range value {
			if r == ' ' {
				space = i
			}
			remaining--
			if r > 126 {
				remaining--
			}
			if remaining < 0 {
				cut = i
				if space > 0 {
					cut = space
				}
				break
			}
		}
		rows = append(rows, prefix+value[:cut])
		if cut == len(value) {
			return rows
		}
		value = strings.TrimLeft(value[cut:], " ")
		if value == "" {
			return rows
		}
		prefix = "    "
	}
}

func expandedNotices(issues []string, width int, plain bool) []string {
	var rows []string
	prefix := partialPrefix
	if plain && len(issues) > 1 {
		rows = append(rows, "PARTIAL")
		prefix = "  - "
	}
	for _, value := range issues {
		rows = appendNotice(rows, prefix, value, width)
		if !plain {
			prefix = "  "
		}
	}
	return rows
}
