package apifortress

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func testFlows(t *testing.T, steps ...map[string]any) (*flows, *time.Time) {
	t.Helper()
	list := make([]any, len(steps))
	for i := range steps {
		list[i] = steps[i]
	}
	f, err := readFlows(map[string]any{"flows": list})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	f.now, f.start = func() time.Time { return now }, now.Add(-48*time.Hour)
	return f, &now
}

func kindsOf(found []flowFinding) string {
	var out []string
	for _, f := range found {
		out = append(out, f.alertType)
	}
	return strings.Join(out, ",")
}

func TestLimitForAStep(t *testing.T) {
	f, now := testFlows(t, map[string]any{"name": "sign-up", "path": "/signup", "max": 5}, map[string]any{"name": "vote", "path": "/polls/{id}/vote", "per": "person", "max": 2, "window_minutes": 10, "count": "all"})
	for i := range 5 {
		if got := f.see("POST", "/signup", "1.2.3.4", "", 201); got != nil {
			t.Fatalf("number %d: %v", i+1, got)
		}
	}
	for _, quiet := range []struct {
		method, path, address string
		status                int
	}{{"GET", "/signup", "1.2.3.4", 200}, {"POST", "/signup", "1.2.3.4", 422}, {"POST", "/signup", "1.2.3.4", 0}, {"POST", "/signup/help", "1.2.3.4", 200}, {"POST", "/signup", "5.6.7.8", 201}, {"POST", "/signup", "", 201}} {
		if got := f.see(quiet.method, quiet.path, quiet.address, "", quiet.status); got != nil {
			t.Errorf("%+v: %v", quiet, got)
		}
	}
	// Another way to write the same address is the same step.
	if got := kindsOf(f.see("POST", "/x/../signup/?a=1", "1.2.3.4", "", 302)); got != "flow_limit" {
		t.Errorf("the sixth: %q", got)
	}
	if got := f.see("POST", "/signup", "1.2.3.4", "", 201); got != nil {
		t.Errorf("told twice: %v", got)
	}
	*now = now.Add(time.Hour)
	if got := f.see("POST", "/signup", "1.2.3.4", "", 201); got != nil {
		t.Errorf("after the hour: %v", got)
	}
	for i, want := range []string{"", "", "flow_limit"} {
		if got := kindsOf(f.see("POST", fmt.Sprintf("/polls/%d/vote", i), "1.2.3.4", "anna", 403)); got != want {
			t.Errorf("vote %d: %q", i+1, got)
		}
	}
	if got := f.see("POST", "/polls/1/vote", "1.2.3.4", "", 200); got != nil || f.unknown["who"] != 2 {
		t.Errorf("nobody knows the person: %v %v", got, f.unknown)
	}
}

func TestOrderOfSteps(t *testing.T) {
	steps := []map[string]any{{"name": "pay", "path": "/orders/{id}/pay", "after": "basket", "window_minutes": 30}, {"name": "basket", "path": "/cart/*", "method": "PUT"}}
	f, now := testFlows(t, steps...)
	pay := func(person string, status int) string {
		return kindsOf(f.see("POST", "/orders/7/pay", "1.2.3.4", person, status))
	}
	f.see("PUT", "/cart/items/3", "1.2.3.4", "anna", 200)
	*now = now.Add(20 * time.Minute)
	if got := pay("anna", 200); got != "" {
		t.Errorf("an ordinary purchase: %q", got)
	}
	if got := pay("bert", 200); got != "flow_skipped" {
		t.Errorf("no basket: %q", got)
	}
	if got := pay("bert", 200); got != "" {
		t.Errorf("told twice: %q", got)
	}
	if got := pay("carl", 409) + pay("", 200); got != "" {
		t.Errorf("refused, or unknown person: %q", got)
	}
	f.see("PUT", "/cart/items/3", "1.2.3.4", "dora", 404)
	if got := pay("dora", 200); got != "flow_skipped" {
		t.Errorf("the basket failed: %q", got)
	}
	*now = now.Add(20 * time.Minute)
	if got := pay("anna", 200); got != "flow_skipped" {
		t.Errorf("the basket is too old: %q", got)
	}
	// Soon after the start the earlier step may lie before it.
	f, now = testFlows(t, steps...)
	f.start = now.Add(-time.Minute)
	if got := pay("bert", 200); got != "" || f.unknown["start"] != 1 {
		t.Errorf("soon after the start: %q %v", got, f.unknown)
	}
}

func TestFullTableOfStepsSaysUnknown(t *testing.T) {
	f, now := testFlows(t, map[string]any{"name": "pay", "path": "/pay", "after": "basket"}, map[string]any{"name": "basket", "path": "/cart"})
	for i := range maxFlowPeople + 1 {
		f.see("POST", "/cart", "1.2.3.4", fmt.Sprint("p", i), 200)
	}
	if got := f.see("POST", "/pay", "1.2.3.4", "stranger", 200); got != nil || f.unknown["full"] < 2 || len(f.done) != maxFlowPeople {
		t.Errorf("%v %v %d", got, f.unknown, len(f.done))
	}
	*now = now.Add(25 * time.Hour) // old entries make room
	f.see("POST", "/cart", "1.2.3.4", "new", 200)
	if len(f.done) != 1 {
		t.Errorf("%d entries stay", len(f.done))
	}
}

func TestWrongFlowSettings(t *testing.T) {
	good := map[string]any{"name": "a", "path": "/a", "max": 1}
	for _, list := range []any{
		"a", []any{}, []any{"a"}, []any{map[string]any{"name": "a"}}, []any{map[string]any{"path": "/a"}}, []any{map[string]any{"name": "a", "path": "a"}}, []any{map[string]any{"name": "a", "path": "/a*"}}, []any{map[string]any{"name": "a", "path": "/*"}},
		[]any{map[string]any{"name": "a", "path": "/a", "max": 0}}, []any{map[string]any{"name": "a", "path": "/a", "max": 1.5}}, []any{map[string]any{"name": "a", "path": "/a", "window_minutes": 5000}}, []any{map[string]any{"name": "a", "path": "/a", "per": "ip"}},
		[]any{map[string]any{"name": "a", "path": "/a", "count": "some"}}, []any{map[string]any{"name": "a", "path": "/a", "limit": 5}}, []any{good, good}, []any{map[string]any{"name": "a", "path": "/a", "after": "b"}}, []any{map[string]any{"name": "a", "path": "/a", "after": "a"}},
	} {
		if _, err := readFlows(map[string]any{"flows": list}); err == nil {
			t.Errorf("accepted: %v", list)
		}
	}
	if f, err := readFlows(nil); f != nil || err != nil || f.status() != nil {
		t.Error("off by default")
	}
}

func TestFlowsInTheModule(t *testing.T) {
	f, alerts := startedWith(t, t.TempDir(), map[string]any{"flows": []any{map[string]any{"name": "sign-up", "path": "/signup", "max": 2}}})
	for range 4 {
		e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
		e.SourceIP, e.Details = "93.184.20.9", map[string]any{"method": "POST", "path": "/signup", "status_code": "201"}
		_ = f.HandleEvent(e)
	}
	n := 0
	for _, a := range *alerts {
		if a.Type == "flow_limit" && a.Severity == core.SeverityMedium {
			n++
		}
	}
	if n != 1 || !strings.Contains(fmt.Sprint(f.Evidence()), "people_remembered:1") {
		t.Errorf("%d alerts, %v", n, f.Evidence())
	}
}

const shopAnswers = `openapi: 3.1.0
info: {title: Shop, version: "1"}
paths:
  /users/{id}:
    get:
      responses:
        "200": {description: ok, content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}}
        "4XX": {description: no, content: {application/problem+json: {schema: {type: object, properties: {title: {type: string}}}}}}
  /users:
    get: {responses: {default: {description: ok, content: {application/json: {schema: {type: object, properties: {items: {type: array, items: {$ref: "#/components/schemas/User"}}, next: {type: string}}}}}}}}
  /open:
    get: {responses: {"200": {description: ok, content: {application/json: {schema: {type: object, properties: {a: {type: string}}, additionalProperties: true}}}}}}
  /free:
    get: {responses: {"200": {description: ok, content: {application/json: {schema: {type: object}}}}}}
  /none:
    get: {responses: {"200": {description: ok}}}
components:
  schemas:
    Base: {type: object, properties: {id: {type: integer}, tags: {type: object, additionalProperties: {type: string}}}}
    User:
      allOf:
        - {$ref: "#/components/schemas/Base"}
        - {type: object, properties: {name: {type: string}, secretWord: {type: string, writeOnly: true}, address: {type: object, properties: {city: {type: string}}}}}
`

func TestAnswersAgainstTheAPIFile(t *testing.T) {
	for _, c := range []struct {
		path, body, want string
		status           int
	}{
		{"/users/7", `{"id":1,"name":"A","tags":{"any":"x"},"address":{"city":"B"}}`, "", 200},
		{"/users/7", `{"id":1,"name":"A","loyalty":5}`, "loyalty LOW", 200},
		{"/users/7", `{"id":1,"address":{"city":"B","geo":{"lat":1}}}`, "address.geo LOW", 200},
		{"/users/7", `{"id":1,"salary":5}`, "salary MEDIUM", 200},
		{"/users/7", `{"id":1,"secretWord":"x"}`, "secretWord MEDIUM", 200},
		{"/users?page=2", `{"items":[{"id":1},{"id":2,"birthday":"2000-01-01"}],"next":"x"}`, "items[].birthday MEDIUM", 200},
		{"/users/7", `{"title":"not found","trace":"x"}`, "trace LOW", 404},
		{"/users/7", `{"loyalty":5}`, "", 500}, {"/open", `{"b":1}`, "", 200}, {"/free", `{"b":1}`, "", 200}, {"/none", `{"b":1}`, "", 200}, {"/unknown", `{"b":1}`, "", 200}, {"/users/7", `<html>`, "", 200}, {"/users/7", `[1,2]`, "", 200}, {"/users/7", `"text"`, "", 200},
	} {
		f, alerts := startedWith(t, t.TempDir(), map[string]any{"openapi_spec": writeSpec(t, shopAnswers)})
		for range 2 {
			e := core.NewSecurityEvent("web", "http_response", core.SeverityInfo, "answer")
			e.SourceIP, e.Details = "93.184.20.9", map[string]any{"method": "GET", "path": c.path, "status_code": c.status, "response_body": c.body}
			_ = f.HandleEvent(e)
		}
		var got []string
		for _, a := range *alerts {
			if a.Type == "undeclared_answer_field" {
				_, rest, _ := strings.Cut(a.Description, " holds ")
				fields, _, _ := strings.Cut(rest, ". Your")
				got = append(got, fields+" "+a.Severity.String())
			}
		}
		slices.Sort(got)
		if strings.Join(got, ";") != c.want {
			t.Errorf("%s %d %s: %v, want %q", c.path, c.status, c.body, got, c.want)
		}
	}
}

func writeSpec(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFlowLimitCountsOtherLetterSizes(t *testing.T) {
	f, err := readFlows(map[string]any{"flows": []any{map[string]any{"name": "sign-up", "path": "/signup", "max": 2}}})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, path := range []string{"/signup", "/Signup", "/SIGNUP"} {
		n += len(f.see("POST", path, "203.0.113.9", "", 200))
	}
	if n != 1 {
		t.Errorf("%d findings", n)
	}
}
