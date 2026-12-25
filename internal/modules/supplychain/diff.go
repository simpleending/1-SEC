package supplychain

import (
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// plainLines returns what a change puts in, without the marks of the diff.
func plainLines(diff string) string {
	var out strings.Builder
	for line := range strings.Lines(addedLines(diff)) {
		out.WriteString(strings.TrimPrefix(line, "+"))
	}
	return out.String()
}

// addedLines keeps what a change puts in. What it takes out harms nobody.
func addedLines(diff string) string {
	diff, _ = core.ScanText(diff, core.LongText)
	var out strings.Builder
	for line := range strings.Lines(diff) {
		if !strings.HasPrefix(line, "-") {
			out.WriteString(line)
		}
	}
	return out.String()
}
