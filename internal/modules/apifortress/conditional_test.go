package apifortress

import (
	"slices"
	"strings"
	"testing"
)

const deliverySchema = `openapi: 3.1.1
info: {title: Delivery, version: "1"}
components:
  schemas:
    Gift:
      required: [note]
      properties:
        note: {type: string, minLength: 1}
paths:
  /options:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              if:
                required: [mode]
                properties:
                  mode: {const: ship}
              then: {required: [destination]}
              else: {required: [time]}
              dependentSchemas:
                gift: {$ref: '#/components/schemas/Gift'}
                sample: false
                label: true
      responses:
        "200": {description: OK}
`

func TestOrderConditionalFields(t *testing.T) {
	s, err := parseAPISchema([]byte(deliverySchema))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.unsupported) > 0 {
		t.Fatal(s.unsupported)
	}
	for _, tc := range []struct {
		name, body string
		faults     int
	}{
		{"destination", `{"mode":"ship","destination":"Gallery"}`, 0},
		{"missing destination", `{"mode":"ship","time":null}`, 1},
		{"pickup", `{"mode":"desk","time":"morning"}`, 0},
		{"missing pickup time", `{"mode":"desk","destination":"Gallery"}`, 1},
		{"no mode", `{"time":null}`, 0},
		{"note required for false", `{"gift":false,"time":0}`, 1},
		{"gift note", `{"gift":null,"time":0,"note":"Please wrap"}`, 0},
		{"gift note type", `{"gift":true,"time":0,"note":true}`, 1},
		{"independent checks", `{"gift":null,"mode":"ship","sample":null}`, 3},
		{"unrelated note allowed", `{"label":true,"time":"early","note":0}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.check(apiRequest{method: "POST", target: "/options", body: &tc.body})
			if len(got.unchecked) != 0 || len(got.violations) != tc.faults {
				t.Fatalf("got %+v, want %d findings", got, tc.faults)
			}
			for _, v := range got.violations {
				if strings.Contains(v, "Gallery") || strings.Contains(v, "desk") || strings.Contains(v, "ship") {
					t.Fatal("value or trial result disclosed")
				}
			}
		})
	}
}
func TestOrderConditionalBranches(t *testing.T) {
	s := &apiSchema{is31: true}
	for _, tc := range []struct {
		name          string
		schema        map[string]any
		faults, skips int
	}{
		{"ignored without predicate", map[string]any{"then": false, "else": false}, 0, 0},
		{"predicate alone", map[string]any{"if": false}, 0, 0},
		{"only then", map[string]any{"if": false, "then": false}, 0, 0},
		{"only else", map[string]any{"if": true, "else": false}, 0, 0},
		{"select then", map[string]any{"if": true, "then": false, "else": true}, 1, 0},
		{"select else", map[string]any{"if": false, "then": true, "else": false}, 1, 0},
		{"condition uncertain", map[string]any{"if": map[string]any{"$dynamicRef": "#local"}, "then": false, "else": false}, 0, 1},
		{"unselected branch", map[string]any{"if": true, "then": true, "else": map[string]any{"$dynamicRef": "#local"}}, 0, 0},
		{"nested", map[string]any{"if": true, "then": map[string]any{"if": false, "then": true, "else": false}}, 1, 0},
		{"separate sibling scopes", map[string]any{"allOf": []any{map[string]any{"if": true}, map[string]any{"then": false}}}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := schemaCheck{schema: s}
			c.validate(tc.schema, []any{1}, "item", 0)
			if len(c.violations) != tc.faults || len(c.unchecked) != tc.skips {
				t.Fatalf("got %v, %v", c.violations, c.unchecked)
			}
		})
	}
}
func TestOrderConditionalDefinitions(t *testing.T) {
	for _, rule := range [][2]string{
		{"then: {required: [destination]}", "then: 7"},
		{"else: {required: [time]}", "else: [1]"},
		{"then: {required: [destination]}", "then: {$ref: '#/components/schemas/Absent'}"},
		{"dependentSchemas:", "dependentSchemas: []\n              sampleOptions:"},
		{"gift: {$ref: '#/components/schemas/Gift'}", "gift: [true]"},
		{"#/components/schemas/Gift", "#/components/schemas/Absent"},
	} {
		if _, err := parseAPISchema([]byte(strings.Replace(deliverySchema, rule[0], rule[1], 1))); err == nil {
			t.Errorf("accepted %s", rule[1])
		}
	}
	old, err := parseAPISchema([]byte(strings.Replace(deliverySchema, "3.1.1", "3.0.3", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(old.unsupported, []string{"dependentSchemas", "else", "if", "then"}) {
		t.Fatal(old.unsupported)
	}
	body := "{}"
	got := old.check(apiRequest{method: "POST", target: "/options", body: &body})
	if len(got.unchecked) == 0 || len(got.violations) > 0 {
		t.Fatalf("3.0 must stay partial %+v", got)
	}
}
func TestOrderConditionalLimits(t *testing.T) {
	for _, rule := range []map[string]any{
		{"if": true, "then": false, "else": false},
		{"dependentSchemas": map[string]any{"gift": false}},
	} {
		c := schemaCheck{schema: &apiSchema{is31: true}, steps: maxSchemaSteps - 1}
		c.validate(rule, map[string]any{"gift": true}, "body", 0)
		if len(c.unchecked) == 0 || len(c.violations) > 0 {
			t.Fatalf("limit produced a decision %+v", c)
		}
	}
}

func TestOrderDialectSelection(t *testing.T) {
	const custom = "https://example.invalid/fictional"
	const ordinary = "https://json-schema.org/draft/2020-12/schema"
	for _, tc := range []struct {
		name, doc, root string
		partial         bool
		faults          int
	}{
		{"custom default", custom, "", true, 0},
		{"explicit base", "https://spec.openapis.org/oas/3.1/dialect/base", "", false, 1},
		{"explicit draft", ordinary, "", false, 1},
		{"local override", custom, ordinary, false, 1},
		{"custom override", ordinary, custom, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "jsonSchemaDialect: " + tc.doc + "\n" + deliverySchema
			if tc.root != "" {
				text = strings.Replace(text, "type: object", "$schema: "+tc.root+"\n              type: object", 1)
			}
			s, err := parseAPISchema([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			b := "{\"mode\":\"desk\"}"
			got := s.check(apiRequest{method: "POST", target: "/options", body: &b})
			if (len(got.unchecked) > 0) != tc.partial || len(got.violations) != tc.faults {
				t.Fatal(got)
			}
		})
	}
}
func TestOrderDialectScope(t *testing.T) {
	c := schemaCheck{schema: &apiSchema{is31: true}}
	obj := map[string]any{"properties": map[string]any{
		"a": map[string]any{"$schema": "https://example.invalid/dialect", "if": true, "then": false},
		"b": map[string]any{"if": true, "then": false},
	}}
	c.validate(obj, map[string]any{"a": "day", "b": "night"}, "body", 0)
	if len(c.unchecked) == 0 || len(c.violations) != 1 || !strings.Contains(c.violations[0], "body.b:") || c.other {
		t.Fatal(c)
	}
}
