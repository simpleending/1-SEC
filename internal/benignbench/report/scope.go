package main

import (
	"fmt"
	"io"
	"strings"
)

// Membership follows the distinct case denominators, even when both
// exception counts are zero. A module can supply quiet and warning cases.
type caseCoverage struct {
	Modules, Quiet     int
	Warnings, Unscored []string
}

func (s summary) coverage() caseCoverage {
	c := caseCoverage{Modules: len(s.Modules)}
	for _, m := range s.Modules {
		if m.Quiet > 0 {
			c.Quiet++
		}
		if m.WarningExpected > 0 {
			c.Warnings = append(c.Warnings, m.Module)
		}
		if m.Unscored > 0 {
			c.Unscored = append(c.Unscored, m.Module)
		}
	}
	return c
}

func (c caseCoverage) QuietLabel() string {
	return fmt.Sprintf("Quiet cases in %d of %d modules", c.Quiet, c.Modules)
}

func (c caseCoverage) WarningLabel() string {
	return fmt.Sprintf("Expected to warn in %d of %d modules", len(c.Warnings), c.Modules)
}

func (c caseCoverage) WarningNames() string  { return strings.Join(c.Warnings, ", ") }
func (c caseCoverage) UnscoredNames() string { return strings.Join(c.Unscored, ", ") }

func (c caseCoverage) writeText(w io.Writer) {
	if c.Modules == 0 {
		return
	}
	fmt.Fprintln(w, c.WarningLabel())
	if len(c.Warnings) > 0 {
		fmt.Fprintln(w, "  "+c.WarningNames())
	}
	if len(c.Unscored) > 0 {
		fmt.Fprintln(w, "No flag expectation")
		fmt.Fprintln(w, "  "+c.UnscoredNames())
	}
}
