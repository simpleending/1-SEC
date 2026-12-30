package apifortress

import (
	"slices"
	"strings"
	"testing"
)

const shopSchema = `openapi: 3.1.1
info: {title: Print shop, version: "1"}
components:
  schemas:
    Count: {type: integer, minimum: 1, maximum: 3}
paths:
  /order:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              dependentRequired:
                pickup: [region, slot]
                gift: [note]
              properties:
                line:
                  type: array
                  prefixItems:
                    - {type: string, pattern: '^(art|music)$'}
                    - {$ref: '#/components/schemas/Count'}
                  items: {type: boolean}
                pair:
                  type: array
                  prefixItems: [true, {type: string}]
                  items: false
      responses:
        "200": {description: OK}
`

func TestOrderDependenciesAndPositions(t *testing.T) {
	s, err := parseAPISchema([]byte(shopSchema))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.unsupported) != 0 {
		t.Fatal(s.unsupported)
	}
	for _, tc := range []struct {
		name, body string
		faults     int
	}{
		{"absent", "{}", 0},
		{"unrelated", `{"region":"East"}`, 0},
		{"null is present", `{"pickup":null,"region":false,"slot":null}`, 0},
		{"requires both", `{"pickup":false}`, 2},
		{"one missing", `{"pickup":"Tuesday","region":"East"}`, 1},
		{"two triggers", `{"pickup":false,"gift":null,"slot":1}`, 2},
		{"empty line", `{"line":[]}`, 0},
		{"short line", `{"line":["art"]}`, 0},
		{"two positions", `{"line":["music",2]}`, 0},
		{"tail values", `{"line":["art",1,true,false]}`, 0},
		{"wrong first", `{"line":["paper",1]}`, 1},
		{"wrong second", `{"line":["art","2"]}`, 1},
		{"wrong count", `{"line":["art",4]}`, 1},
		{"wrong trailing type", `{"line":["art",1,"yes"]}`, 1},
		{"compound", `{"gift":true,"line":[1,0,4]}`, 4},
		{"boolean allowed", `{"pair":[null,"music"]}`, 0},
		{"boolean forbidden", `{"pair":[null,"music","extra"]}`, 1},
		{"limited findings", `{"gift":true,"pickup":null,"line":[1,0,4,4,4,4]}`, maxSchemaFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := s.check(apiRequest{method: "POST", target: "/order", body: &tc.body, contentType: "application/json"})
			if len(r.unchecked) != 0 || len(r.violations) != tc.faults {
				t.Fatalf("got %+v, want %d problems", r, tc.faults)
			}
			again := s.check(apiRequest{method: "POST", target: "/order", body: &tc.body, contentType: "application/json"})
			if !slices.Equal(r.violations, again.violations) {
				t.Fatal("order changed")
			}
			if strings.Contains(strings.Join(r.violations, " "), "Tuesday") {
				t.Fatal("input value in finding")
			}
		})
	}
}

func TestOrderSchemaDialect(t *testing.T) {
	old, err := parseAPISchema([]byte(strings.Replace(shopSchema, "3.1.1", "3.0.3", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(old.unsupported, []string{"dependentRequired", "prefixItems"}) {
		t.Fatal(old.unsupported)
	}
	body := `{"line":["art",2],"gift":true}`
	got := old.check(apiRequest{method: "POST", target: "/order", body: &body})
	if len(got.unchecked) == 0 || len(got.violations) != 0 {
		t.Fatal(got)
	}
	for _, item := range []struct{ before, after string }{
		{"pickup: [region, slot]", "pickup: region"},
		{"pickup: [region, slot]", "pickup: [region, region]"},
		{"pickup: [region, slot]", "pickup: [1]"},
		{"prefixItems: [true, {type: string}]", "prefixItems: []"},
		{"prefixItems: [true, {type: string}]", "prefixItems: [1]"},
		{"#/components/schemas/Count", "#/components/schemas/Missing"},
	} {
		if _, err := parseAPISchema([]byte(strings.Replace(shopSchema, item.before, item.after, 1))); err == nil {
			t.Errorf("accepted %q", item.after)
		}
	}
}

func TestOrderPositionsInParameters(t *testing.T) {
	spec := `openapi: 3.1.1
paths:
  /hours:
    get:
      parameters:
        - name: X-Shift
          in: header
          required: true
          schema:
            type: array
            prefixItems: [{type: string}, {type: integer, minimum: 1, maximum: 8}]
            items: {type: boolean}
        - name: batch
          in: query
          schema:
            type: array
            prefixItems: [{type: integer}, {type: boolean}]
            items: false
      responses:
        "200": {description: OK}
`
	s, err := parseAPISchema([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		header, query string
		partial       bool
		issues        int
	}{
		{"eve,2,true", "batch=12&batch=true", false, 0},
		{"eve,9", "", false, 1},
		{"eve,2,12", "", false, 1},
		{"eve,2", "batch=no&batch=true", false, 1},
		{"eve,2", "batch=12&batch=2", false, 1},
		{"eve,2", "batch=12&batch=false&batch=7", false, 1},
		{"2,true", "", true, 0},
	} {
		got := s.check(apiRequest{method: "GET", target: "/hours", headers: map[string]string{"X-Shift": tc.header}, partialHeaders: tc.partial, query: &tc.query})
		if (len(got.unchecked) > 0) != tc.partial || len(got.violations) != tc.issues {
			t.Errorf("%+v => %+v", tc, got)
		}
	}
}

func TestOrderEvidenceLimits(t *testing.T) {
	s := &apiSchema{is31: true}
	// Partial input may lack the start of the sequence. Counts still have a lower bound.
	param := apiParam{in: "header", name: "X-Line", schema: map[string]any{
		"type": "array", "prefixItems": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}, "maxItems": 2,
	}}
	for _, tc := range []struct {
		name, style string
		values      []string
		violations  int
	}{
		{"unknown positions", "simple", []string{"2", "true"}, 0},
		{"too many regardless of position", "simple", []string{"art,2", "true"}, 1},
		{"unknown serialization", "unrecognized", []string{"art,2,true"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := param
			p.style = tc.style
			c := schemaCheck{schema: s}
			c.parameter(p, tc.values, "header", true)
			if len(c.unchecked) == 0 || len(c.violations) != tc.violations {
				t.Fatalf("got %v and %v", c.unchecked, c.violations)
			}
		})
	}
	for _, tt := range []struct {
		rule  map[string]any
		value any
	}{
		{map[string]any{"dependentRequired": map[string]any{"gift": []any{"note"}}}, map[string]any{"gift": true}},
		{map[string]any{"prefixItems": []any{false}}, []any{"example"}},
	} {
		c := schemaCheck{schema: s, steps: maxSchemaSteps - 1}
		c.validate(tt.rule, tt.value, "body", 0)
		if len(c.unchecked) == 0 || len(c.violations) != 0 {
			t.Fatalf("limit produced a decision %+v", c)
		}
	}
}

func TestOrderUnsupportedChild(t *testing.T) {
	raw := strings.Replace(shopSchema, "prefixItems: [true, {type: string}]", "prefixItems: [true, {type: array, $dynamicRef: '#local'}]", 1)
	s, err := parseAPISchema([]byte(raw))
	if err != nil || !slices.Contains(s.unsupported, "$dynamicRef") {
		t.Fatalf("unsupported prefix rule missing, %v", err)
	}
	b := `{"pair":[1,[]]}`
	got := s.check(apiRequest{method: "POST", target: "/order", body: &b})
	if len(got.unchecked) == 0 || len(got.violations) != 0 {
		t.Fatalf("unexpected result %+v", got)
	}
}
