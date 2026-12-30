package apifortress

import (
	"slices"
	"strings"
	"testing"
)

func collectionSpec(rule string) string {
	return "openapi: 3.1.1\ninfo: {title: Inventory, version: '1'}\npaths:\n  /stock:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema: " + rule + "\n      responses:\n        '200': {description: OK}\n"
}

func TestOrderCollectionRules(t *testing.T) {
	for _, tc := range []struct {
		name, rule, body string
		want             int
		partial          bool
	}{
		{"one match", "{contains: {type: integer}}", "[false,2,null]", 0, false},
		{"no match", "{contains: {type: integer}}", "[false,null]", 1, false},
		{"empty", "{contains: true}", "[]", 1, false},
		{"lower bound zero", "{contains: false, minContains: 0}", "[true]", 0, false},
		{"upper bound zero", "{contains: {type: string}, minContains: 0, maxContains: 0}", "[\"paper\"]", 1, false},
		{"integer-valued limit", "{contains: true, minContains: 2.0, maxContains: 2}", "[1,2]", 0, false},
		{"minimum short", "{contains: {type: boolean}, minContains: 2}", "[1,true]", 1, false},
		{"too many", "{contains: {type: integer}, maxContains: 1}", "[1,2,false]", 1, false},
		{"limits without contains", "{minContains: 2, maxContains: 0}", "[3]", 0, false},
		{"prefix also counts", "{prefixItems: [true], items: {type: integer}, contains: {type: string}}", "[\"blue\",4]", 0, false},
		{"items independent", "{items: {type: integer}, contains: {type: string}}", "[\"blue\",4]", 1, false},
		{"nested arrays", "{items: {contains: {type: number}}}", "[[1],[true]]", 1, false},
		{"not array", "{contains: false}", "{}", 0, false},
		{"unknown match", "{contains: {$dynamicRef: '#local'}}", "[{}]", 0, true},
		{"known excess", "{contains: {if: {type: object}, then: {$dynamicRef: '#local'}}, maxContains: 1}", "[1,2,{}]", 1, true},
		{"names not values", "{propertyNames: {const: sku}}", "{\"sku\":false}", 0, false},
		{"empty name", "{propertyNames: {minLength: 1}}", "{\"\":true}", 1, false},
		{"empty object", "{propertyNames: false}", "{}", 0, false},
		{"names and values", "{propertyNames: {minLength: 3}, additionalProperties: {type: string}}", "{\"ab\":false}", 2, false},
		{"two patterns", "{patternProperties: {'^s': {type: integer}, 'k$': {minimum: 2}}}", "{\"stock\":1}", 1, false},
		{"declared and matched", "{properties: {sku: {type: string}}, patternProperties: {'^s': {maxLength: 2}}}", "{\"sku\":\"blue\"}", 1, false},
		{"additional exempt", "{patternProperties: {'[0-9]': true}, additionalProperties: false}", "{\"x1x\":null}", 0, false},
		{"additional applies", "{patternProperties: {'[0-9]': true}, additionalProperties: false}", "{\"s\":null}", 1, false},
		{"unknown expression", "{patternProperties: {'(?=s)': false}, additionalProperties: false}", "{\"sku\":1}", 0, true},
		{"known and unknown", "{patternProperties: {'(?=s)': false, '^s': false}, additionalProperties: false}", "{\"sku\":1}", 1, true},
		{"unicode key", "{patternProperties: {'^\\p{Letter}+$': {type: number}}, additionalProperties: false}", "{\"café\":2}", 0, false},
		{"empty expression", "{patternProperties: {'': false}}", "{\"\":true}", 1, false},
		{"unselected dependency", "{if: {required: [box]}, then: {propertyNames: false}}", "{\"bag\":0}", 0, false},
		{"unknown predicate", "{if: {contains: {$dynamicRef: '#local'}}, then: false, else: false}", "[{}]", 0, true},
		{"bounded findings", "{propertyNames: false, patternProperties: {'': false}}", "{\"a\":1,\"b\":2,\"c\":3}", maxSchemaFindings, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseAPISchema([]byte(collectionSpec(tc.rule)))
			if err != nil {
				t.Fatal(err)
			}
			got := s.check(apiRequest{method: "POST", target: "/stock", body: &tc.body})
			if len(got.violations) != tc.want || (len(got.unchecked) > 0) != tc.partial {
				t.Fatalf("want %d findings and partial=%v, got %+v", tc.want, tc.partial, got)
			}
		})
	}
}

func TestOrderCollectionDefinitions(t *testing.T) {
	for _, clause := range []string{
		"minContains: -1", "maxContains: 1.1", "minContains: true", "maxContains: '2'",
		"contains: null", "propertyNames: []", "patternProperties: []", "patternProperties: {x: 3}",
		"contains: {$ref: '#/components/schemas/Unknown'}", "patternProperties: {x: {$ref: '#/components/schemas/Unknown'}}",
		"propertyNames: {$ref: '#/components/schemas/Unknown'}",
	} {
		if _, err := parseAPISchema([]byte(collectionSpec("{" + clause + "}"))); err == nil {
			t.Errorf("accepted %s", clause)
		}
	}
	rule := "{propertyNames: false, patternProperties: {stock: false}, additionalProperties: false, contains: false, minContains: 2, maxContains: 3}"
	for _, version := range []string{"legacy", "other dialect"} {
		doc := collectionSpec(rule)
		if version == "legacy" {
			doc = strings.Replace(doc, "3.1.1", "3.0.4", 1)
		} else {
			doc = "jsonSchemaDialect: https://example.invalid/other\n" + doc
		}
		s, err := parseAPISchema([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"propertyNames", "contains", "patternProperties", "minContains", "maxContains"} {
			if !slices.Contains(s.unsupported, name) {
				t.Errorf("%s missing %s", version, name)
			}
		}
		for _, body := range []string{"{\"stock\":true}", "[]"} {
			got := s.check(apiRequest{method: "POST", target: "/stock", body: &body})
			if len(got.unchecked) == 0 || len(got.violations) != 0 {
				t.Fatalf("%s %+v", version, got)
			}
		}
	}
}

func TestOrderCollectionLimits(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		value any
	}{
		{"{contains: true}", []any{1, 2}},
		{"{propertyNames: false}", map[string]any{"july": 2}},
		{"{patternProperties: {'^a': false}}", map[string]any{"april": 1}},
	} {
		s, err := parseAPISchema([]byte(collectionSpec(tc.rule)))
		if err != nil {
			t.Fatal(err)
		}
		c := schemaCheck{schema: s, steps: maxSchemaSteps - 1}
		c.validate(s.routes[0].ops["POST"].content["application/json"], tc.value, "body", 0)
		if len(c.violations) > 0 || len(c.unchecked) == 0 || c.steps > maxSchemaSteps+1 {
			t.Fatalf("budget produced a decision %+v", c)
		}
	}
}

func TestOrderCollectionHeaders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		schema  map[string]any
		line    string
		partial bool
		want    int
	}{
		{"partial below min", map[string]any{"contains": true, "minContains": 3}, "a,b", true, 0},
		{"complete below min", map[string]any{"contains": true, "minContains": 3}, "a,b", false, 1},
		{"partial known excess", map[string]any{"contains": true, "maxContains": 1}, "a,b", true, 1},
		{"cut before possible match", map[string]any{"contains": map[string]any{"const": "last"}}, strings.Repeat("other,", 4096) + "last", false, 0},
		{"unrecognized dialect", map[string]any{"$schema": "https://example.invalid/version", "prefixItems": []any{false}}, "a,b", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.schema["type"] = "array"
			c := schemaCheck{schema: &apiSchema{is31: true}}
			c.parameter(apiParam{in: "header", schema: tc.schema}, []string{tc.line}, "header", tc.partial)
			if len(c.violations) != tc.want {
				t.Fatalf("unexpected decision %+v", c)
			}
			if len(tc.line) > 4096 && len(c.unchecked) == 0 {
				t.Fatal("no truncation notice")
			}
		})
	}
}

func BenchmarkOrderCollectionCheck(b *testing.B) {
	s, err := parseAPISchema([]byte(collectionSpec(
		"{type: object, propertyNames: {pattern: '^[a-z]+$'}, patternProperties: {'^box': {type: array, items: {type: integer}, contains: {minimum: 2}, minContains: 2, maxContains: 3}}, additionalProperties: false}",
	)))
	if err != nil {
		b.Fatal(err)
	}
	for _, fixture := range []struct {
		name, body string
		issues     int
	}{
		{"Ready", "{\"boxes\":[1,2,3,4]}", 0},
		{"TooFew", "{\"boxes\":[1,1,1,2]}", 1},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			request := apiRequest{method: "POST", target: "/stock", body: &fixture.body, contentType: "application/json"}
			b.ReportAllocs()
			for b.Loop() {
				got := s.check(request)
				if len(got.unchecked) > 0 || len(got.violations) != fixture.issues {
					b.Fatalf("unexpected result %+v", got)
				}
			}
		})
	}
}
