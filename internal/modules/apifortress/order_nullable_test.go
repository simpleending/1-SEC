package apifortress

import (
	"fmt"
	"testing"
)

// Only use invented order forms. In OpenAPI 3.0 nullable modifies a local
// type, never the rest of the schema. In 3.1 use an explicit null type.
func TestOrderOptionalNote(t *testing.T) {
	const form = `openapi: %s
info: {title: Library orders, version: "1"}
components:
  schemas:
    Note: {type: string}
paths:
  /order:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                note: %s
      responses:
        "200": {description: OK}
`
	for _, tc := range []struct {
		name, version, schema, value string
		accept                       bool
	}{
		{"optional absent", "3.0.4", "{type: string}", "", true},
		{"strict string", "3.0.4", "{type: string}", "null", false},
		{"local type", "3.0.4", "{type: string, nullable: true}", "null", true},
		{"ordinary text", "3.0.4", "{type: string, nullable: true}", `"blue"`, true},
		{"other type", "3.0.4", "{type: string, nullable: true}", "7", false},
		{"disabled", "3.0.4", "{type: string, nullable: false}", "null", false},
		{"array", "3.0.4", "{type: array, items: {type: string}, nullable: true}", "null", true},
		{"number", "3.0.4", "{type: number, nullable: true, minimum: 2}", "null", true},
		{"untyped", "3.0.4", "{nullable: true}", "null", true},
		{"untyped choice", "3.0.4", "{nullable: true, enum: [blue, white]}", "null", false},
		{"choice without null", "3.0.4", "{type: string, nullable: true, enum: [blue, white]}", "null", false},
		{"choice with null", "3.0.4", "{type: string, nullable: true, enum: [blue, null]}", "null", true},
		{"null spelling", "3.0.4", "{type: string, nullable: true, enum: [blue, 'null']}", "null", false},
		{"literal spelling", "3.0.4", "{type: string, nullable: true, enum: [blue, 'null']}", `"null"`, true},
		{"intersection", "3.0.4", "{type: string, nullable: true, allOf: [{type: string}]}", "null", false},
		{"required branch", "3.0.4", "{nullable: true, anyOf: [{type: string}, {type: number}]}", "null", false},
		{"one nullable branch", "3.0.4", "{oneOf: [{type: string, nullable: true}, {type: number}]}", "null", true},
		{"two matching branches", "3.0.4", "{type: string, nullable: true, oneOf: [{type: string, nullable: true}, {type: number, nullable: true}]}", "null", false},
		{"reference", "3.0.4", "{$ref: '#/components/schemas/Note', nullable: true}", "null", false},
		{"modern absent", "3.1.1", "{type: string, nullable: true}", "", true},
		{"modern strict", "3.1.1", "{type: string, nullable: true}", "null", false},
		{"modern label", "3.1.1", "{type: string, nullable: true}", `"blue"`, true},
		{"modern union", "3.1.1", "{type: [string, 'null']}", "null", true},
		{"modern union text", "3.1.1", "{type: [string, 'null']}", `"blue"`, true},
		{"modern boolean", "3.1.1", "{type: [string, 'null']}", "false", false},
		{"modern null only", "3.1.1", "{type: 'null', nullable: false}", "null", true},
		{"modern restricted union", "3.1.1", "{type: [string, 'null'], nullable: true, enum: [blue, white]}", "null", false},
		{"modern const", "3.1.1", "{nullable: true, const: blue}", "null", false},
		{"modern choice", "3.1.1", "{nullable: true, enum: [blue, null]}", "null", true},
		{"modern condition", "3.1.1", "{nullable: true, if: {type: 'null'}, then: false}", "null", false},
		{"modern reference", "3.1.1", "{$ref: '#/components/schemas/Note', nullable: true}", "null", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema, err := parseAPISchema([]byte(fmt.Sprintf(form, tc.version, tc.schema)))
			if err != nil {
				t.Fatal(err)
			}
			body := "{}"
			if tc.value != "" {
				body = `{"note":` + tc.value + "}"
			}
			result := schema.check(apiRequest{method: "POST", target: "/order", body: &body, contentType: "application/json"})
			if len(result.unchecked) != 0 || (len(result.violations) == 0) != tc.accept {
				t.Fatalf("schema result %+v, expected valid=%v", result, tc.accept)
			}
		})
	}
}
