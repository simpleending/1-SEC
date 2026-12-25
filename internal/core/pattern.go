package core

import (
	"regexp"
	"sync"
)

var patterns sync.Map // expression -> *regexp.Regexp

// Pattern compiles an expression on first use and reuses it afterwards. Only
// pass expressions written in the source: every one is kept for good.
func Pattern(expression string) *regexp.Regexp {
	if found, ok := patterns.Load(expression); ok {
		return found.(*regexp.Regexp)
	}
	kept, _ := patterns.LoadOrStore(expression, regexp.MustCompile(expression))
	return kept.(*regexp.Regexp)
}
