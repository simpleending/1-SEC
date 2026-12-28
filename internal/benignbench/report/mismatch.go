package main

import (
	"fmt"
	"maps"
	"strings"
)

// Only disagreements between two individually validated runs get a breakdown.
// Keep the original first failure available to callers of confirm.
type outcomeMismatch struct {
	series
	reason string
}

func (e outcomeMismatch) Error() string {
	return fmt.Sprintf("%s/%s: %s", e.Module, e.Profile, e.reason)
}

// Within each run, summarize has already checked all rounds, labels and
// shared positions. Use one round and count each distinct position once.
// Only catalog names and aggregate counts may enter the diagnostic.
func mismatchDetails(a, b *run) string {
	const line = "\n%-20s %-8s %5v %5v %9v  %s"
	var rows strings.Builder
	affected := 0
	for _, route := range catalog {
		profiles, types := "", "match"
		labelsDiffer := false
		flags, info := 0, 0
		for _, name := range []string{"spread", "repeat"} {
			key := slot{series{route.name, name}, 0}
			x, y := a.trials[key], b.trials[key]
			if x.Label != y.Label {
				// A module uses the same label in both profiles. There is
				// no basis for matching its positions across these files.
				labelsDiffer, profiles = true, "both"
				break
			}
			sameTypes := maps.Equal(x.Types, y.Types)
			if x.RecordStates == y.RecordStates && sameTypes {
				continue
			}
			if profiles == "" {
				profiles = name
			} else {
				profiles = "both"
			}
			if !sameTypes {
				types = "differ"
			}
			start := 0
			if name == "repeat" {
				start = shared
			}
			for i := start; i < len(x.RecordStates); i++ {
				left, right := x.RecordStates[i], y.RecordStates[i]
				if hasFlag(left) != hasFlag(right) {
					flags++
				} else if left != right {
					info++
				}
			}
		}
		if profiles == "" {
			continue
		}
		affected++
		if labelsDiffer {
			fmt.Fprintf(&rows, line, route.name, profiles, "-", "-", "-", "labels differ")
		} else {
			fmt.Fprintf(&rows, line, route.name, profiles, flags+info, flags, info, types)
		}
	}
	var text strings.Builder
	fmt.Fprintf(&text, "No report written. Differences in %d of %d modules.", affected, len(catalog))
	fmt.Fprintf(&text, line, "Module", "Profiles", "Cases", "Flags", "Info only", "Type counts")
	text.WriteString(rows.String())
	text.WriteString("\nEach changed case counts once, even when it appears in both profiles.")
	text.WriteString("\nFlags count changes in flag status. Info only means just the notice changed.")
	text.WriteString("\nType counts compare totals by type within each profile.")
	return text.String()
}
