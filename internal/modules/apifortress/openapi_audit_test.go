package apifortress

import (
	"strings"
	"testing"
)

func auditText(t *testing.T, text string) (list []string) {
	t.Helper()
	s, err := parseAPISchema([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range s.audit() {
		list = append(list, f.Level+" "+f.Where+": "+f.Text)
	}
	return list
}

func TestWeakPlacesOfAnOpenAPIFile(t *testing.T) {
	got := strings.Join(auditText(t, `openapi: 3.0.3
info: {title: Shop, version: "1"}
servers: [{url: http://api.shop.example/v1}, {url: http://localhost:8080}, {url: https://api.shop.example}]
components:
  securitySchemes:
    link: {type: apiKey, in: query, name: key}
    old: {type: http, scheme: Basic}
  schemas:
    User: {type: object, properties: {name: {type: string}, password: {type: string}, friends: {type: array, items: {$ref: "#/components/schemas/User"}}}}
paths:
  /users:
    get: {responses: {"200": {description: ok, content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}}}}
    post: {requestBody: {content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}}, responses: {"201": {description: ok}}}
  /news:
    delete: {security: [], responses: {"204": {description: ok}}}
  /cart:
    put: {security: [{}, {old: []}], responses: {"204": {description: ok}}}
  /typo:
    get: {security: [{olld: []}], responses: {"200": {description: ok}}}
`), "\n")
	for _, want := range []string{
		"medium security scheme link: The key is part of the address",
		"low security scheme old: Basic sends",
		"medium server http://api.shop.example/v1: This address has no encryption",
		"medium GET /users: The file demands no sign-in",
		"medium GET /users: The answer may hold password",
		"high POST /users: The file demands no sign-in for a change",
		"low POST /users: No upper limit for friends, name, password.",
		"low POST /users: Unknown fields are accepted in the body.",
		"low DELETE /news: Everybody may change something here",
		"low PUT /cart: The sign-in is optional here",
		`medium GET /typo: The sign-in "olld" is not described`,
	} {
		if strings.Count(got, want) != 1 {
			t.Errorf("%q is missing or there twice in\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n") + 1; n != 11 || !strings.HasPrefix(got, "high") {
		t.Errorf("%d findings:\n%s", n, got)
	}
}

func TestGoodOpenAPIFile(t *testing.T) {
	if got := auditText(t, `openapi: 3.1.0
info: {title: Shop, version: "1"}
servers: [{url: https://api.shop.example}, {url: /v2}, {url: "http://127.0.0.1:3000"}]
security: [{bearer: []}]
components: {securitySchemes: {bearer: {type: http, scheme: bearer}, key: {type: apiKey, in: header, name: X-Key}}}
paths:
  /users:
    get: {responses: {"200": {description: ok, content: {application/json: {schema: {type: array, items: {type: object, properties: {name: {type: string}, pinned: {type: boolean}, saltwater: {type: string}}}}}}}}}
    post:
      requestBody: {content: {application/json: {schema: {type: object, additionalProperties: false, properties: {name: {type: [string, "null"], maxLength: 80}, kind: {type: string, enum: [a, b]}, id: {type: string, format: uuid}, tags: {type: array, maxItems: 5, items: {type: string, pattern: "^[a-z]{1,9}$"}}, password: {type: string, maxLength: 200}}}}}}
      responses: {"201": {description: ok, content: {application/json: {schema: {type: object, properties: {password: {type: string, writeOnly: true}}}}}}}
  /auth/login:
    post: {security: [], responses: {"200": {description: ok}}}
  /health:
    get: {security: [], responses: {"200": {description: ok}}}
  /products:
    get: {security: [], responses: {"200": {description: ok}}}
`); len(got) != 0 {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
}
