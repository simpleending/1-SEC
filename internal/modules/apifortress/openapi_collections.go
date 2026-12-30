package apifortress

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
)

// The same expression can appear on values, on names and in several
// operations. A nil entry records a pattern this reader cannot evaluate.
func (s *apiSchema) compilePattern(pattern string, unsupported map[string]bool) {
	if _, seen := s.patterns[pattern]; seen {
		return
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		unsupported["pattern (not RE2)"] = true
	}
	s.patterns[pattern] = compiled
}

// Validate the 2020-12 collection rules when loading the document. Their
// children use the same reference, pattern and depth checks as other schemas.
func (s *apiSchema) collectionSchemas(object map[string]any, unsupported map[string]bool) ([]any, error) {
	var children []any
	for _, name := range []string{"contains", "propertyNames", "unevaluatedItems", "unevaluatedProperties"} {
		if rule, ok := object[name]; ok {
			if !isSubschema(rule) {
				return nil, fmt.Errorf("%s must be a schema", name)
			}
			children = append(children, rule)
		}
	}
	for _, name := range []string{"minContains", "maxContains"} {
		if raw, ok := object[name]; ok {
			n, valid := toBig(raw)
			if !valid || n.Sign() < 0 || n.IsInf() || !n.IsInt() {
				return nil, fmt.Errorf("%s must be a nonnegative integer", name)
			}
		}
	}
	if raw, present := object["patternProperties"]; present {
		rules, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("patternProperties must be an object")
		}
		for pattern, rule := range rules {
			if !isSubschema(rule) {
				return nil, errors.New("patternProperties entries must be schemas")
			}
			s.compilePattern(pattern, unsupported)
			children = append(children, rule)
		}
	}
	return children, nil
}

// A failed trial excludes one element. Its findings don't belong to the
// enclosing array. An incomplete element can still contribute to a minimum,
// but only confirmed matches count towards an excess.
func (c *schemaCheck) contains(object map[string]any, items []any, at string, depth int, complete bool, seen *evaluated) {
	rule, present := object["contains"]
	if !present || !c.schema.is31 || c.other {
		return
	}
	matched, unknown := 0, 0
	for i, item := range items {
		failed, uncertain := c.try(rule, item, at, depth+1, nil)
		if c.steps > maxSchemaSteps {
			c.skip(at + ": array membership limit")
			return
		}
		switch {
		case uncertain:
			unknown++
		case !failed:
			seen.item(i)
			matched++
		}
	}
	if unknown > 0 {
		c.skip(at + ": incomplete array membership check")
	}
	c.bound(object, "maxContains", matched, at, "has more than maxContains matches", false)
	if !complete {
		return
	}
	if _, given := object["minContains"]; given {
		c.bound(object, "minContains", matched+unknown, at, "has fewer than minContains matches", true)
	} else if matched+unknown == 0 {
		c.fail(at, "has no item matching contains")
	}
}

func orderedPatterns(rules map[string]any) []string {
	if len(rules) == 0 {
		return nil
	}
	names := make([]string, 0, len(rules))
	for name := range rules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Every matching expression applies, including on a named property. Only
// keys known to match no rule are eligible for additionalProperties.
func (c *schemaCheck) matchProperty(names []string, rules map[string]any, name string, value any, where string, depth int) bool {
	matched := false
	for _, pattern := range names {
		c.steps++
		if c.steps > maxSchemaSteps {
			c.skip(where + ": property pattern limit")
			return true
		}
		re := c.schema.patterns[pattern]
		if re == nil {
			c.skip(where + ": property pattern cannot be evaluated")
			matched = true
			continue
		}
		if re.MatchString(name) {
			c.validate(rules[pattern], value, where, depth+1)
			matched = true
			if len(c.violations) >= maxSchemaFindings || c.steps > maxSchemaSteps {
				return true
			}
		}
	}
	return matched
}
