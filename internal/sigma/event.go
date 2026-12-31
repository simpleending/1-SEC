package sigma

import (
	"fmt"
	"strconv"
	"strings"
)

// Event is one record as rules see it. Prepare it with NewEvent; use it from
// one goroutine only.
type Event struct {
	Sources []LogSource
	// Lookup returns the values of a field, or nothing when it is absent.
	Lookup func(field string) []any
	// Text is searched by rules that name words without a field.
	Text []string

	lower  map[string]string
	fields map[string][]any
}

func (e *Event) values(field string) []any {
	v, found := e.fields[field]
	if !found {
		if v = e.Lookup(field); e.fields == nil {
			e.fields = make(map[string][]any, 32)
		}
		e.fields[field] = v
	}
	return v
}

// From reports whether a rule for this log source applies to the event.
func (e *Event) From(want LogSource) bool {
	for _, have := range e.Sources {
		if (want.Category == "" || want.Category == have.Category) &&
			(want.Service == "" || want.Service == have.Service) &&
			(want.Product == "" || have.Product == "" || want.Product == have.Product) {
			return true
		}
	}
	return false
}

// folded returns the text in lower case and remembers it: many rules look at
// the same few fields.
func (e *Event) folded(text string) string {
	if low, found := e.lower[text]; found {
		return low
	}
	if e.lower == nil {
		e.lower = make(map[string]string, 16)
	}
	low := strings.ToLower(text)
	e.lower[text] = low
	return low
}

func asText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
