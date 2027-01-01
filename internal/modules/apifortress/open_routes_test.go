package apifortress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

const lockedAPI = `openapi: 3.0.3
info: {title: Shop, version: "1"}
security: [{bearer: []}]
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
    key: {type: apiKey, in: header, name: X-Shop-Key}
    link: {type: apiKey, in: query, name: ticket}
    session: {type: apiKey, in: cookie, name: shop_session}
    cert: {type: mutualTLS}
paths:
  /invoices/{id}:
    get: {responses: {"200": {description: ok}}}
    delete: {responses: {"204": {description: ok}}}
  /products:
    get: {security: [], responses: {"200": {description: ok}}}
  /offers:
    get: {security: [{}, {bearer: []}], responses: {"200": {description: ok}}}
  /stock:
    get: {security: [{key: []}], responses: {"200": {description: ok}}}
  /download:
    get: {security: [{link: []}], responses: {"200": {description: ok}}}
  /basket:
    get: {security: [{session: []}], responses: {"200": {description: ok}}}
  /machines:
    get: {security: [{cert: []}], responses: {"200": {description: ok}}}
  /typo:
    get: {security: [{nobody: []}], responses: {"200": {description: ok}}}
`

func lockedSettings(t *testing.T) map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(lockedAPI), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"openapi_spec": path}
}

func apiCall(method, path string, status int, headers map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
	e.Source, e.SourceIP = "gateway", "93.184.20.9"
	e.Details["method"], e.Details["path"], e.Details["status_code"] = method, path, status
	if headers != nil {
		e.Details["headers"] = headers
	}
	return e
}

func TestRoutesThatAnswerWithoutASignIn(t *testing.T) {
	browser := map[string]any{"User-Agent": "curl/8"}
	known := []*core.SecurityEvent{ // this source does report sign-ins
		apiCall("GET", "/invoices/1", 200, map[string]any{"Authorization": "REDACTED"}),
		apiCall("GET", "/stock", 200, map[string]any{"X-Shop-Key": "k"}),
		apiCall("GET", "/basket", 200, map[string]any{"Cookie": "shop_session=a"}),
	}
	open := func(before []*core.SecurityEvent, e *core.SecurityEvent) []*core.Alert {
		return ofType(sendAll(t, lockedSettings(t), append(append([]*core.SecurityEvent{}, before...), e)...), "open_route")
	}
	with := func(e *core.SecurityEvent, key string, value any) *core.SecurityEvent {
		e.Details[key] = value
		return e
	}
	for what, e := range map[string]*core.SecurityEvent{
		"read":                     apiCall("GET", "/invoices/7", 200, browser),
		"delete":                   apiCall("DELETE", "/invoices/7", 204, browser),
		"empty sign-in":            apiCall("GET", "/invoices/7", 200, map[string]any{"Authorization": "", "User-Agent": "x"}),
		"another key":              apiCall("GET", "/stock", 200, browser),
		"no ticket":                apiCall("GET", "/download?file=7", 200, browser),
		"no session":               apiCall("GET", "/basket", 200, browser),
		"head lines as text":       with(apiCall("GET", "/invoices/7", 200, nil), "headers", "User-Agent: curl/8\nAccept: */*"),
		"status as text, a number": with(apiCall("GET", "/invoices/7", 200, browser), "status_code", "206"),
	} {
		got := open(known, e)
		if len(got) != 1 || got[0].Severity != core.SeverityMedium {
			t.Errorf("%s: %d alerts", what, len(got))
		}
	}
	seen := with(apiCall("GET", "/invoices/7", 200, browser), "response_body", `{"id":7,"total":12}`)
	if got := open(known, seen); len(got) != 1 || got[0].Severity != core.SeverityHigh || !strings.Contains(got[0].Description, "/invoices/{id}") {
		t.Errorf("the record itself was seen: %+v", got)
	}

	for what, e := range map[string]*core.SecurityEvent{
		"signed in":               apiCall("GET", "/invoices/7", 200, map[string]any{"Authorization": "Bearer x"}),
		"refused":                 apiCall("GET", "/invoices/7", 401, browser),
		"sent to the sign-in":     apiCall("GET", "/invoices/7", 302, browser),
		"no status":               apiCall("GET", "/invoices/7", 0, browser),
		"public by the file":      apiCall("GET", "/products", 200, browser),
		"sign-in is optional":     apiCall("GET", "/offers", 200, browser),
		"what a browser may do":   apiCall("OPTIONS", "/invoices/7", 204, browser),
		"no headers in the log":   apiCall("GET", "/invoices/7", 200, nil),
		"cut headers":             with(apiCall("GET", "/invoices/7", 200, browser), "headers_truncated", true),
		"a cookie instead":        apiCall("GET", "/invoices/7", 200, map[string]any{"Cookie": "sid=1"}),
		"a client certificate":    apiCall("GET", "/machines", 200, browser),
		"certificate by proxy":    apiCall("GET", "/invoices/7", 200, map[string]any{"X-Forwarded-Client-Cert": "Hash=1"}),
		"the log knows the user":  with(apiCall("GET", "/invoices/7", 200, browser), "user_id", "anna"),
		"ticket in the address":   apiCall("GET", "/download?ticket=abc", 200, browser),
		"ticket in the query":     with(apiCall("GET", "/download", 200, browser), "query", "ticket=abc"),
		"query not reported":      apiCall("GET", "/download", 200, browser),
		"a scheme that is not in": apiCall("GET", "/typo", 200, browser),
		"route not in the file":   apiCall("GET", "/health", 200, browser),
		"the body says no":        with(apiCall("GET", "/invoices/7", 200, browser), "response_body", `{"error":"not authenticated"}`),
	} {
		if got := open(known, e); len(got) != 0 {
			t.Errorf("%s: %s", what, got[0].Description)
		}
	}
	// A source that never shows a sign-in may leave it out on purpose.
	if got := open(nil, apiCall("GET", "/invoices/7", 200, browser)); len(got) != 0 {
		t.Errorf("source without sign-ins: %s", got[0].Description)
	}
	var many []*core.SecurityEvent
	for range 40 {
		many = append(many, apiCall("GET", "/invoices/7", 200, browser), apiCall("GET", "/invoices/8", 200, browser))
	}
	if got := open(append(append([]*core.SecurityEvent{}, known...), many...), many[0]); len(got) != 1 {
		t.Errorf("one open route raised %d alerts", len(got))
	}
}
