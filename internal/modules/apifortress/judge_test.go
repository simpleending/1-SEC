package apifortress

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// judged gives the names of what the door finds.
func judged(f *Fortress, details map[string]any) (rules []string, partly bool) {
	partly = f.JudgeWeb(&core.SecurityEvent{Type: "http_request", Details: details}, func(found core.WebFinding) { rules = append(rules, found.Rule) })
	return rules, partly
}

func levels(n int) string { return strings.Repeat("{a", n) + strings.Repeat("}", n) }

// A query must not get around the limits by its form, its place or its size.
func TestGraphQLCannotHideFromTheLimits(t *testing.T) {
	f, _ := contractFortress(t, map[string]any{})
	post := func(path, media, body string) map[string]any {
		return map[string]any{"method": "POST", "path": path, "content_type": media, "body": body}
	}
	quoted := func(text string) string { q, _ := json.Marshal(text); return string(q) }
	send := func(path, query string) map[string]any {
		return post(path, "application/json", `{"query":`+quoted(query)+`}`)
	}
	ask := func(query string) map[string]any {
		return map[string]any{"method": "GET", "path": "/graphql", "query": query}
	}
	deep := levels(30)
	escaped := url.QueryEscape(deep)
	costly := "{ users(first: 30000) { posts(first: 30000) { id } } "
	for name, c := range map[string]struct {
		details map[string]any
		want    string
	}{
		"deeper than the reader follows":  {send("/graphql", levels(205)), "graphql_depth"},
		"much deeper":                     {send("/graphql", levels(2000)), "graphql_depth"},
		"cost beside a very deep part":    {send("/graphql", costly+levels(205)[1:]), "graphql_cost graphql_depth"},
		"deep question for the schema":    {send("/graphql", "{__schema"+levels(300)+"}"), "graphql_depth graphql_introspection"},
		"broken sign in another field":    {ask("query=" + escaped + "&x=%"), "graphql_depth"},
		"broken sign in the query":        {ask("query=" + escaped + "%23%"), "graphql_depth"},
		"semicolon in another field":      {ask("query=" + escaped + "&x=a;b"), "graphql_depth"},
		"semicolon in the query":          {ask("query=" + escaped + "%23;"), "graphql_depth"},
		"harmless query first":            {ask("query=%7Ba%7D&query=" + escaped), "graphql_depth"},
		"harmless query last":             {ask("query=" + escaped + "&query=%7Ba%7D"), "graphql_depth"},
		"QUERY beside query":              {post("/graphql", "application/json", `{"query":"`+deep+`","QUERY":"{a}"}`), "graphql_depth"},
		"number in Query":                 {post("/graphql", "application/json", `{"query":"`+deep+`","Query":5}`), "graphql_depth"},
		"the same name twice":             {post("/graphql", "application/json", `{"query":"`+deep+`","query":"{a}"}`), "graphql_depth"},
		"two sets of variables":           {post("/graphql", "application/json", `{"query":"query($n:Int){a(first:$n){b}}","variables":{"n":9000000},"Variables":{"n":1}}`), "graphql_cost"},
		"large number after many sets":    {post("/graphql", "application/json", `{"query":"query($n:Int){a(first:$n){b}}"`+strings.Repeat(`,"variables":{"n":1}`, 60)+`,"variables":{"n":9000000}}`), "graphql_cost"},
		"one set leaves the start value":  {post("/graphql", "application/json", `{"query":"query($n:Int=9000000){a(first:$n){b}}","variables":{"n":1},"Variables":{}}`), "graphql_cost"},
		"start value in an object":        {post("/graphql", "application/json", `{"query":"query($p:P={first:9000000}){a(page:$p){b}}"}`), "graphql_cost"},
		"start value of a later question": {post("/graphql", "application/json", `{"query":"query A($n:Int=1){a(first:$n){b}} query B($n:Int=9000000){a(first:$n){b}}"}`), "graphql_cost"},
		"short form at another page":      {send("/api", deep), "graphql_depth"},
		"many spaces first":               {send("/api", strings.Repeat(" ", 5000)+"query "+deep), "graphql_depth"},
		"a description first":             {send("/graphql", `"note" query `+deep), "graphql_depth"},
		"description of a variable":       {send("/graphql", `query("how many" $n: Int) `+deep), "graphql_depth"},
		"form":                            {post("/graphql", "application/x-www-form-urlencoded", "query="+escaped), "graphql_depth"},
		"form at another page":            {post("/api", "application/x-www-form-urlencoded", "query="+escaped), "graphql_depth"},
		"form with files":                 {post("/graphql", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{\"query\":"+quoted(deep)+"}\r\n--x--\r\n"), "graphql_depth"},
		"form with files and a batch":     {post("/graphql", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n[{\"query\":"+quoted(deep)+"}]\r\n--x--\r\n"), "graphql_depth"},
		"plain text that begins with {":   {post("/graphql", "application/graphql", deep), "graphql_depth"},
		"list with one wrong entry":       {post("/graphql", "application/json", `[1,{"query":`+quoted(deep)+`}]`), "graphql_depth"},
		"levels after a description":      {send("/graphql", `"""{"""`+deep), "graphql_depth"},
	} {
		got, _ := judged(f, c.details)
		slices.Sort(got)
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, want %s", name, got, c.want)
		}
	}
	if m, err := measureGraphQL(graphqlQuestion{query: levels(205)}); err != nil || m.depth != 205 || !m.cut {
		t.Errorf("%+v %v", m, err)
	}
	// Where the reader gives up, the door must know it.
	for name, d := range map[string]map[string]any{
		"cut JSON": post("/graphql", "application/json", `{"query":"{a{b`), "no end": send("/graphql", "{a{b}"), "packed": post("/graphql", "", "\x1f\x8b\x08 zip"), "too many parts": send("/api", "query {a(x:"+strings.Repeat("[", 210_000)),
		"cut form with files": post("/graphql", "multipart/form-data; boundary=x", "--x\r\n"), "lists in lists": send("/graphql", "{a(x:"+strings.Repeat("[", 300)+strings.Repeat("]", 300)+")}"),
	} {
		if got, partly := judged(f, d); !partly {
			t.Errorf("%s: not unsure, %v", name, got)
		}
	}
}

func TestOrdinaryGraphQLClientsPassTheDoor(t *testing.T) {
	f, _ := contractFortress(t, map[string]any{})
	post := func(path, media, body string) map[string]any {
		return map[string]any{"method": "POST", "path": path, "content_type": media, "body": body}
	}
	const form = "--x\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{\"query\":\"mutation($f: Upload!) { upload(file: $f) { id } }\",\"variables\":{\"f\":null}}\r\n--x\r\nContent-Disposition: form-data; name=\"map\"\r\n\r\n{\"0\":[\"variables.f\"]}\r\n--x\r\nContent-Disposition: form-data; name=\"0\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\r\n--x--\r\n"
	for name, d := range map[string]map[string]any{
		"Apollo":                 post("/graphql", "application/json", `{"operationName":"Cart","variables":{"first":50},"query":"query Cart($first: Int!) {\n  cart { items(first: $first) { edges { node { id __typename product { title } } } } }\n}\n\nfragment P on Product { id }"}`),
		"stored query":           post("/graphql", "application/json", `{"operationName":"A","variables":{},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}`),
		"stored, by GET":         {"method": "GET", "path": "/graphql", "query": "operationName=A&variables=%7B%7D&extensions=%7B%22persistedQuery%22%3A%7B%22version%22%3A1%7D%7D"},
		"by GET":                 {"method": "GET", "path": "/graphql", "query": "query=%7Bme%7Bid%7D%7D"},
		"batch":                  post("/graphql", "application/json; charset=utf-8", `[{"query":"{ a }"},{"query":"query B($id: ID!) { b(id: $id) { c } }","variables":{"id":"7"}}]`),
		"file upload":            post("/graphql", "multipart/form-data; boundary=x", form),
		"preflight":              {"method": "OPTIONS", "path": "/graphql"},
		"page of the tool":       {"method": "GET", "path": "/graphql"},
		"search":                 {"method": "GET", "path": "/search", "query": "query=red+shoes&x=%"},
		"search for braces":      {"method": "GET", "path": "/search", "query": "query=%7Bname%7D"},
		"Elasticsearch":          post("/items/_search", "application/json", `{"query":{"match":{"title":"query { a }"}}}`),
		"Mongo filter":           post("/find", "application/json", `{"query":"{ \"age\": { \"$gt\": 5 } }"}`),
		"template text":          post("/mail", "application/json", `{"query":"{{ customer.name }}, hello"}`),
		"SQL page":               post("/report", "application/json", `{"query":"select name from shops"}`),
		"broken and not GraphQL": post("/api", "application/json", `{"query":"{ a: [1,2"}`),
	} {
		if got, partly := judged(f, d); len(got) > 0 || partly {
			t.Errorf("%s: %v, unsure %v", name, got, partly)
		}
	}
}

func TestEveryTokenOfARequestIsChecked(t *testing.T) {
	keys := newTestKeys(t)
	f, alerts := contractFortress(t, map[string]any{"jwt": map[string]any{"jwks_file": keys.jwks}})
	forged := "Bearer " + signToken(t, map[string]any{"alg": "RS256", "kid": "rsa"}, goodClaims(), func([]byte) []byte { return []byte("forged") })
	for name, value := range map[string]any{"once": forged, "twice": []any{forged, forged}, "behind another one": []any{"Basic YTpi", forged}, "in one line": "Basic YTpi, " + forged} {
		rules, _ := judged(f, map[string]any{"method": "GET", "path": "/x", "headers": map[string]any{"Authorization": value}})
		if strings.Join(rules, " ") != "jwt_signature_invalid" {
			t.Errorf("%s: %v", name, rules)
		}
	}
	// The door leaves the token out of the event, and the alert must still come.
	event := core.NewSecurityEvent("web_door", "http_request", core.SeverityInfo, "Request at the web door")
	event.SourceIP, event.RequestID = "203.0.113.9", "00ff"
	event.Details = map[string]any{"method": "GET", "path": "/x", "headers": map[string]any{"Authorization": "REDACTED"}, core.WebDoorMark: "refused",
		core.WebDoorFound: []core.WebFinding{{Rule: "jwt_signature_invalid", Group: "api", Severity: core.SeverityHigh, Field: "authorization", Note: "signature does not verify"}}}
	_ = f.HandleEvent(event)
	got := alerts.GetAlerts(core.SeverityInfo, 10)
	if len(got) != 1 || got[0].Type != "jwt_signature_invalid" || got[0].Severity != core.SeverityHigh || got[0].Metadata["request_id"] != "00ff" || !strings.Contains(got[0].Description, "does not verify") {
		t.Errorf("%+v", got)
	}
}

// One undeclared route among many declared ones must not turn the list around.
func TestDeclaredRoutesAreNeverJoined(t *testing.T) {
	var spec strings.Builder
	spec.WriteString("openapi: 3.0.3\ninfo: {title: a, version: \"1\"}\npaths:\n")
	for i := range 55 {
		fmt.Fprintf(&spec, "  /api/%s:\n    get: {responses: {200: {description: ok}}}\n", word(i))
	}
	folder := t.TempDir()
	f, _ := startedWith(t, folder, map[string]any{"openapi_spec": writeFile(t, "a.yaml", spec.String())})
	see := func(path string) {
		_ = f.HandleEvent(&core.SecurityEvent{Type: "http_request", Source: "x", SourceIP: "203.0.113.9", Details: map[string]any{"method": "GET", "path": path, "status_code": 200}})
	}
	for i := range 55 {
		see("/api/" + word(i))
	}
	see("/api/old-export")
	check := func(want map[string]int) {
		t.Helper()
		got := map[string]int{}
		for _, r := range f.APIRoutes().Routes {
			got[r.Group]++
			if r.Group == "not declared" && want["not declared"] == 1 && r.Path != "/api/old-export" {
				t.Errorf("undeclared route is named %s", r.Path)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%v, want %v", got, want)
		}
	}
	check(map[string]int{"declared": 55, "not declared": 1})
	for i := range 60 { // the others are still joined
		see("/api/x" + word(i))
	}
	for _, r := range f.APIRoutes().Routes {
		if r.Group == "declared, never used" || r.Group == "declared" && r.Calls != 1 {
			t.Fatalf("%+v", r)
		}
	}
	if n := len(f.APIRoutes().Routes); n > 55+maxRouteWords+1 {
		t.Errorf("%d routes", n)
	}
}
