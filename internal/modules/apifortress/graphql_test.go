package apifortress

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func graphqlAlerts(t *testing.T, settings map[string]any, details map[string]any) []string {
	t.Helper()
	f, alerts := startedWith(t, t.TempDir(), settings)
	e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
	e.SourceIP, e.Details = "93.184.20.9", details
	_ = f.HandleEvent(e)
	_ = f.HandleEvent(e) // the same again must not add an alert
	var names []string
	for _, a := range *alerts {
		if strings.HasPrefix(a.Type, "graphql") {
			names = append(names, a.Type+" "+a.Severity.String())
		}
	}
	slices.Sort(names)
	return names
}

func posted(query string, more ...string) map[string]any {
	body := `{"query":` + quoteJSON(query) + strings.Join(more, "") + `}`
	return map[string]any{"method": "POST", "path": "/graphql", "body": body, "content_type": "application/json"}
}

func quoteJSON(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestGraphQLInOrdinaryRequests(t *testing.T) {
	deep := strings.Repeat("{a", 30) + strings.Repeat("}", 30)
	bomb := "query { ...f0 } "
	for i := range 20 {
		bomb += fmt.Sprintf("fragment f%d on A { x ...f%d ...f%d } ", i, i+1, i+1)
	}
	bomb += "fragment f20 on A { y }"
	many := "{"
	for i := range 60 {
		many += fmt.Sprintf(" a%d: user(id: %d) { name }", i, i)
	}
	many += "}"
	for name, c := range map[string]struct {
		details map[string]any
		want    string
	}{
		"deep":                     {posted(deep), "graphql_depth HIGH"},
		"deep through fragments":   {posted("query { a { ...x } } fragment x on A " + levels(14)[:28] + " ...y " + strings.Repeat("}", 14) + " fragment y on A " + levels(14)), "graphql_depth HIGH"},
		"deep in the address":      {map[string]any{"method": "GET", "path": "/graphql?query=" + url.QueryEscape(deep)}, "graphql_depth HIGH"},
		"deep in the query field":  {map[string]any{"method": "GET", "path": "/api/graphql", "query": "query=" + url.QueryEscape(deep)}, "graphql_depth HIGH"},
		"on a path without a name": {map[string]any{"method": "POST", "path": "/api", "body": `{"query":"query A ` + deep + `"}`}, "graphql_depth HIGH"},
		"plain body":               {map[string]any{"method": "POST", "path": "/graphql", "content_type": "application/graphql", "body": "query " + deep}, "graphql_depth HIGH"},
		"aliases":                  {posted(many), "graphql_alias_abuse HIGH"},
		"aliases in fragments":     {posted(strings.Replace(many, "a30:", "...x } fragment x on A { a30:", 1)), "graphql_alias_abuse HIGH"},
		"loop":                     {posted("query { a { ...x } } fragment x on A { b { ...y } } fragment y on B { c { ...x } }"), "graphql_fragment_loop HIGH"},
		"loop with itself":         {posted("{ a } fragment x on A { ...x }"), "graphql_fragment_loop HIGH"},
		"bomb":                     {posted(bomb), "graphql_fields HIGH"},
		"cost":                     {posted("{ users(first: 1000) { posts(first: 1000) { id } } }"), "graphql_cost MEDIUM"},
		"cost in a variable":       {posted("query($n: Int!) { users(first: $n) { posts(last: $n) { id } } }", `,"variables":{"n":5000}`), "graphql_cost MEDIUM"},
		"cost in a start value":    {posted("query($n: Int = 9000000) { users(limit: $n) { id } }"), "graphql_cost MEDIUM"},
		"cost in an object":        {posted("{ users(pagination: {first: 2000000}) { id } }"), "graphql_cost MEDIUM"},
		"cost in an object, given": {posted("query($p: P) { users(page: $p) { id } }", `,"variables":{"p":{"size":2000000}}`), "graphql_cost MEDIUM"},
		"repeats":                  {posted("{" + strings.Repeat(" name", 80) + "}"), "graphql_repeats MEDIUM"},
		"directives":               {posted("{ name " + strings.Repeat("@a ", 80) + "}"), "graphql_repeats MEDIUM"},
		"long":                     {posted("{ a } #" + strings.Repeat("x", 100_001)), "graphql_length MEDIUM"},
		"schema":                   {posted("query IntrospectionQuery { __schema { types { name fields { name type { ofType { ofType { ofType { ofType { ofType { ofType { ofType { name } } } } } } } } } } } }"), "graphql_introspection MEDIUM"},
		"batch":                    {map[string]any{"method": "POST", "path": "/graphql", "body": "[" + strings.Repeat(`{"query":"{ a }"},`, 21) + `{"query":"{ a }"}]`}, "graphql_batch HIGH"},
		"guesses":                  {posted(`mutation { a: verifyCode(code: "1") { ok } b: verifyCode(code: "2") { ok } c: verifyCode(code: "3") { ok } }`), "graphql_alias_abuse HIGH"},
		"deletes everything":       {posted(`mutation { deleteAllUsers { ok } }`), "graphql_dangerous_mutation MEDIUM"},
	} {
		if got := strings.Join(graphqlAlerts(t, nil, c.details), ","); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestOrdinaryGraphQLStaysQuiet(t *testing.T) {
	code := `query Repo($owner: String!, $name: String!, $n: Int = 50) @cached(ttl: 60) {
  repository(owner: $owner, name: $name) { __typename id ...Head
    issues(first: $n, states: [OPEN], orderBy: {field: UPDATED_AT, direction: DESC}) { totalCount edges { cursor node { id title author { login avatarUrl(size: 48) ... on User { name } } labels(first: 20) { nodes { name color } } } } pageInfo { hasNextPage endCursor } } } }
fragment Head on Repository { description stargazerCount owner { login } }`
	names := "" // as a page that shows eighty different things
	for i := range 80 {
		names += fmt.Sprintf("box%d: item%d { url } ", i, i)
	}
	shop := `{ products(first: 50, query: "title:\"{red}\" } } }") { edges { node { id title variants(first: 100) { edges { node { id price { amount currencyCode } } } } } } } }`
	for name, d := range map[string]map[string]any{
		"code host": posted(code, `,"variables":{"owner":"a","name":"b"}`), "shop": posted(shop), "typename": posted("{ me { __typename id } }"),
		"text with braces":    posted(`mutation { addComment(text: "` + strings.Repeat("{", 40) + `") { id } }`),
		"block text":          posted(`mutation { post(body: """ ` + strings.Repeat("{ a ", 30) + ` \""" x """) { id } }`),
		"comment":             posted("{ a # " + strings.Repeat("{", 30) + "\n }"),
		"form fields":         posted("mutation($i: I!) { save(input: $i) { user { id name email phone } errors { field message } } }", `,"variables":{"i":{"size":"XL","count":"many"}}`),
		"many other names":    posted("{ " + names + "}"),
		"deep page of a shop": posted(levels(23)),
		"few aliases":         posted("{ small: image(size: 64) { url } big: image(size: 1024) { url } }"),
		"stored query":        {"method": "POST", "path": "/graphql", "body": `{"operationName":"A","extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}`},
		"small batch":         {"method": "POST", "path": "/graphql", "body": `[{"query":"{ a }"},{"query":"{ b }"}]`},
		"a search":            {"method": "POST", "path": "/search", "body": `{"query":"` + strings.Repeat("{", 30) + `"}`},
		"another search":      {"method": "GET", "path": "/search?query=query+%7Blanguage%7D"},
		"broken":              posted("query { a { b }"),
		"schema file upload":  {"method": "POST", "path": "/graphql", "content_type": "multipart/form-data; boundary=x", "body": "--x\r\n"},
		"unknown size":        posted("query($n: Int!) { users(first: $n) { id } }"),
		"deletes one":         posted(`mutation { deleteUser(id: 1) { ok } }`),
	} {
		if got := graphqlAlerts(t, nil, d); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestGraphQLLimitsOfTheOwner(t *testing.T) {
	d := posted("{ users(first: 200) { a b c } }")
	if got := graphqlAlerts(t, map[string]any{"graphql_max_cost": 100}, d); strings.Join(got, ",") != "graphql_cost MEDIUM" {
		t.Errorf("own limit: %v", got)
	}
	if got := graphqlAlerts(t, map[string]any{"graphql_max_fields": 2, "graphql_max_length": 10}, d); len(got) != 2 {
		t.Errorf("own limits: %v", got)
	}
}

// A hostile query must be measured as fast as an ordinary one.
func TestGraphQLReaderIsBounded(t *testing.T) {
	bomb := "{ ...f0 } "
	for i := range 3000 {
		bomb += fmt.Sprintf("fragment f%d on A { ...f%d ...f%d ...f%d } ", i, i+1, i+1, i+1)
	}
	for name, q := range map[string]string{
		"bomb": bomb + "fragment f3000 on A { x }", "nesting": strings.Repeat("{a", 100_000), "brackets": "{ a(b: " + strings.Repeat("[", 100_000), "objects": "{ a(b: " + strings.Repeat("{c:", 60_000),
		"quotes": `{ a(b: "` + strings.Repeat(`\"`, 100_000), "block": `{ a(b: """` + strings.Repeat(`\"""`, 60_000), "numbers": "{ a(first: 1e999) { b } }", "minus": "{ a(first: -5) }", "bytes": "{ \xff\xfe }", "empty": "", "half": "query Q($a", "half type": "query Q($a: [[[[",
		"many starts": strings.Repeat("query A { a } ", 15_000),
	} {
		start := time.Now()
		_, _ = measureGraphQL(graphqlQuestion{query: q})
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}

func FuzzMeasureGraphQL(f *testing.F) {
	f.Add("query A($n: Int = 5) @a { b: c(first: $n, x: {y: [1, \"z\"]}) { ...F ... on X { d } } } fragment F on X { e }")
	f.Fuzz(func(t *testing.T, q string) { _, _ = measureGraphQL(graphqlQuestion{query: q}) })
}

// The log line of a request that the door reported is the same cause.
func TestDoorAndLogGiveOneSchemaAlert(t *testing.T) {
	f, alerts := startedWith(t, t.TempDir(), map[string]any{"openapi_spec": writeSpec(t, shopAnswers)})
	send := func(address string, more map[string]any) {
		e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
		e.SourceIP, e.Details = address, map[string]any{"method": "DELETE", "path": "/users/7"}
		for k, v := range more {
			e.Details[k] = v
		}
		_ = f.HandleEvent(e)
	}
	send("93.184.20.9", map[string]any{core.WebDoorMark: "refused", "status_code": 403})
	send("93.184.20.9", map[string]any{core.LogKind: "nginx", "status_code": "403"})
	send("93.184.20.10", map[string]any{core.LogKind: "nginx", "status_code": "403"})
	n := 0
	for _, a := range *alerts {
		if a.Type == "schema_violation" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d alerts, want one for each of the two visitors", n)
	}
}
