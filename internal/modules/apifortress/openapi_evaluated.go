package apifortress

import (
	"fmt"
	"sort"
)

// evaluated belongs to one schema at one instance location. A successful
// in-place subschema contributes its names and indexes to its parent, never
// to a sibling. Descending into a property or item starts a new location.
type evaluated struct {
	names map[string]bool
	items map[int]bool
}

func (e *evaluated) name(key string) {
	if e == nil {
		return
	}
	if e.names == nil {
		e.names = make(map[string]bool)
	}
	e.names[key] = true
}

func (e *evaluated) item(i int) {
	if e == nil {
		return
	}
	if e.items == nil {
		e.items = make(map[int]bool)
	}
	e.items[i] = true
}

func (e *evaluated) merge(child *evaluated) {
	if e == nil || child == nil {
		return
	}
	for key := range child.names {
		e.name(key)
	}
	for i := range child.items {
		e.item(i)
	}
}

// Most requests don't need annotations. Only start tracking for a rule
// that can use them or when an enclosing schema needs this result.
func (c *schemaCheck) track(schema map[string]any, value any, parent *evaluated) *evaluated {
	if !c.schema.is31 || c.other {
		return nil
	}
	switch value.(type) {
	case map[string]any:
		if parent != nil || schema["unevaluatedProperties"] != nil {
			return &evaluated{}
		}
	case []any:
		if parent != nil || schema["unevaluatedItems"] != nil {
			return &evaluated{}
		}
	}
	return nil
}

// Apply the remaining rule only after adjacent schema applicators have
// finished. A partial result cannot show that a location was skipped.
func (c *schemaCheck) remaining(schema map[string]any, value any, at string, depth int, seen *evaluated) {
	switch data := value.(type) {
	case map[string]any:
		rule, ok := schema["unevaluatedProperties"]
		if !ok {
			return
		}
		var names []string
		for name := range data {
			if !seen.names[name] {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			c.validate(rule, data[name], at+"."+safeName(name), depth+1)
			if c.steps > maxSchemaSteps || len(c.violations) >= maxSchemaFindings {
				return
			}
			seen.name(name)
		}
	case []any:
		rule, ok := schema["unevaluatedItems"]
		if !ok {
			return
		}
		for i, item := range data {
			if seen.items[i] {
				continue
			}
			c.validate(rule, item, fmt.Sprintf("%s[%d]", at, i), depth+1)
			if c.steps > maxSchemaSteps || len(c.violations) >= maxSchemaFindings {
				return
			}
			seen.item(i)
		}
	}
}
