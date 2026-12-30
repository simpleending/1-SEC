package apifortress

import (
	"slices"
	"strings"
	"testing"
)

func TestOrderEvaluatedLocations(t *testing.T) {
	for _, tc := range []struct {
		name, rule, body string
		fail, partial    bool
	}{
		{"empty object", "{unevaluatedProperties: false}", "{}", false, false},
		{"declared by any alternative", "{anyOf: [{properties: {red: true}}, {properties: {blue: true}}], unevaluatedProperties: false}", "{\"red\":1,\"blue\":2}", false, false},
		{"discard failed alternative", "{anyOf: [true, {required: [tag], properties: {blue: true}}], unevaluatedProperties: false}", "{\"blue\":2}", true, false},
		{"no sibling sharing", "{allOf: [{properties: {blue: true}}, {unevaluatedProperties: false}]}", "{\"blue\":2}", true, false},
		{"selected alternative", "{oneOf: [{required: [pen], properties: {pen: true}}, {required: [ink], properties: {ink: true}}], unevaluatedProperties: false}", "{\"ink\":2}", false, false},
		{"predicate annotations", "{if: {properties: {label: true}}, unevaluatedProperties: false}", "{\"label\":true}", false, false},
		{"failed predicate", "{if: {properties: {label: false}}, else: true, unevaluatedProperties: false}", "{\"label\":true}", true, false},
		{"unselected branch not visible", "{if: false, then: {properties: {color: true}}, unevaluatedProperties: false}", "{\"color\":true}", true, false},
		{"names are separate", "{propertyNames: true, unevaluatedProperties: false}", "{\"label\":true}", true, false},
		{"dependency on whole object", "{properties: {gift: true}, dependentSchemas: {gift: {properties: {note: true}}}, unevaluatedProperties: false}", "{\"gift\":false,\"note\":\"hello\"}", false, false},
		{"explicit extra", "{additionalProperties: true, unevaluatedProperties: false}", "{\"color\":0}", false, false},
		{"nested remaining schema", "{allOf: [{unevaluatedProperties: {type: number}}], unevaluatedProperties: false}", "{\"red\":1}", false, false},
		{"inner object isolated", "{properties: {item: {properties: {title: true}}}, unevaluatedProperties: false}", "{\"item\":{\"title\":2},\"title\":2}", true, false},
		{"inner negation uses its own annotations", "{not: {anyOf: [true, {properties: {sku: true}}], unevaluatedProperties: false}}", "{\"price\":1}", false, false},
		{"no annotations from negation", "{not: {properties: {sku: false}}, unevaluatedProperties: false}", "{\"sku\":1}", true, false},
		{"integer and tail", "{prefixItems: [{type: integer}], unevaluatedItems: {type: boolean}}", "[1,false]", false, false},
		{"integer and wrong tail", "{prefixItems: [{type: integer}], unevaluatedItems: {type: boolean}}", "[1,\"false\"]", true, false},
		{"only successful contains", "{contains: {type: string}, unevaluatedItems: false}", "[1,\"paper\"]", true, false},
		{"union of contains and prefix", "{prefixItems: [true], contains: {type: string}, unevaluatedItems: false}", "[1,\"paper\"]", false, false},
		{"all array branches", "{anyOf: [{prefixItems: [true]}, {contains: {type: boolean}}], unevaluatedItems: false}", "[1,false]", false, false},
		{"items are scoped", "{prefixItems: [{items: true}], unevaluatedItems: false}", "[[1,2],false]", true, false},
		{"inner unevaluated array", "{allOf: [{unevaluatedItems: true}], unevaluatedItems: false}", "[null,2]", false, false},
		{"partial branch", "{anyOf: [true, {$dynamicRef: '#local'}], unevaluatedProperties: false}", "{\"sku\":3}", false, true},
		{"partial predicate", "{if: {$dynamicRef: '#local'}, then: false, unevaluatedItems: false}", "[1]", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseAPISchema([]byte(collectionSpec(tc.rule)))
			if err != nil {
				t.Fatal(err)
			}
			got := s.check(apiRequest{method: "POST", target: "/stock", body: &tc.body})
			if (len(got.unchecked) > 0) != tc.partial || (len(got.violations) > 0) != tc.fail {
				t.Fatalf("unexpected result %+v", got)
			}
		})
	}
}

func TestOrderEvaluatedSchemaBoundaries(t *testing.T) {
	for _, key := range []string{"unevaluatedProperties", "unevaluatedItems"} {
		for _, bad := range []string{"null", "[]", "4", "{$ref: '#/components/schemas/Missing'}"} {
			if _, err := parseAPISchema([]byte(collectionSpec("{" + key + ": " + bad + "}"))); err == nil {
				t.Errorf("accepted %s %s", key, bad)
			}
		}
	}
	raw := collectionSpec("{unevaluatedProperties: false, unevaluatedItems: false}")
	for _, schema := range []string{strings.Replace(raw, "3.1.1", "3.0.4", 1), "jsonSchemaDialect: https://example.invalid/other\n" + raw} {
		s, err := parseAPISchema([]byte(schema))
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"unevaluatedProperties", "unevaluatedItems"} {
			if !slices.Contains(s.unsupported, key) {
				t.Errorf("missing %s", key)
			}
		}
		for _, body := range []string{"{\"color\":0}", "[1]"} {
			got := s.check(apiRequest{method: "POST", target: "/stock", body: &body})
			if len(got.unchecked) == 0 || len(got.violations) != 0 {
				t.Fatalf("wrong dialect %+v", got)
			}
		}
	}
	s, err := parseAPISchema([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{[]any{1, 2}, map[string]any{"color": false}} {
		c := schemaCheck{schema: s, steps: maxSchemaSteps - 1}
		c.validate(s.routes[0].ops["POST"].content["application/json"], v, "body", 0)
		if c.steps != maxSchemaSteps+1 || len(c.violations) > 0 || len(c.unchecked) == 0 {
			t.Fatalf("budget exceeded %+v", c)
		}
	}
}
