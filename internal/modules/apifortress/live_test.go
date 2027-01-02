package apifortress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const liveSpec = `openapi: 3.0.3
info: {title: shop, version: '1'}
servers: [{url: 'http://elsewhere.example/v9'}]
security: [{user: []}]
components:
  securitySchemes:
    user: {type: http, scheme: bearer}
    page: {type: apiKey, in: query, name: key}
    both: {type: mutualTLS}
  schemas:
    order: {type: object, properties: {id: {type: string}, owner: {type: string}, total: {type: integer}}}
paths:
  /me: {get: {responses: {'200': {description: a, content: {application/json: {schema: {type: object, properties: {name: {type: string}}}}}}}}}
  /open: {get: {responses: {'200': {description: a}}}}
  /empty: {get: {responses: {'204': {description: a}}}}
  /careless: {get: {responses: {'200': {description: a}}}}
  /orders/{id}:
    parameters: [{name: id, in: path, required: true, schema: {type: string}}]
    get: {responses: {'200': {description: a, content: {application/json: {schema: {$ref: '#/components/schemas/order'}}}}}}
    delete: {responses: {'204': {description: a}}}
  /invoices/{invoice}:
    get:
      parameters: [{name: invoice, in: path, required: true, example: 7}]
      responses: {'200': {description: a}}
  /products/{product}:
    get:
      parameters: [{name: product, in: path, required: true, schema: {type: string, default: p 1}}]
      responses: {'200': {description: a}}
  /items/{item}: {get: {parameters: [{name: item, in: path, required: true, schema: {type: string}}], responses: {'200': {description: a}}}}
  /news:
    get:
      security: []
      parameters: [{name: day, in: query, required: true, example: 2026-05-01}, {name: page, in: query, example: 3}]
      responses: {'200': {description: a, content: {application/json: {schema: {type: array, items: {type: object, properties: {title: {type: string}}}}}}}}
  /old: {get: {responses: {'200': {description: a}}}}
  /broken: {get: {responses: {'200': {description: a}}}}
  /hidden: {get: {responses: {'200': {description: a}}}}
  /refuses: {get: {responses: {'200': {description: a}}}}
  /spa: {get: {responses: {'200': {description: a}}}}
  /keyed: {get: {security: [{page: []}], responses: {'200': {description: a}}}}
  /cert: {get: {security: [{both: []}], responses: {'200': {description: a}}}}
  /session/logout: {get: {responses: {'200': {description: a}}}}
  /deleteUser: {get: {responses: {'200': {description: a}}}}
  /jobs: {get: {operationId: startJobs, responses: {'200': {description: a}}}}
  /steered: {get: {parameters: [{name: X-HTTP-Method-Override, in: header, required: true, example: DELETE}], responses: {'200': {description: a}}}}
`

type liveShop struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string
}

func (s *liveShop) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.asked...)
}

func newLiveShop(t *testing.T, elsewhere string) *liveShop {
	s := &liveShop{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.asked = append(s.asked, r.Method+" "+r.URL.RequestURI())
		s.mu.Unlock()
		sent := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		who := map[string]string{"token-of-ann": "ann", "token-of-bob": "bob"}[sent]
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Server", "shop/1.2.3")
		say := func(status int, text string, a ...any) {
			w.WriteHeader(status)
			fmt.Fprintf(w, text, a...)
		}
		switch r.URL.Path {
		case "/open":
			say(200, `{"mail":"ann"}`)
			return
		case "/empty":
			w.WriteHeader(204)
			return
		case "/careless":
			if sent != "" {
				say(200, `{"mail":"ann"}`)
				return
			}
		case "/news":
			say(200, `[{"title":"a","internal_note":"b"}]`)
			return
		case "/old":
			http.Redirect(w, r, elsewhere+"/old", http.StatusFound)
			return
		case "/broken":
			say(500, "Traceback\n  File \"/srv/shop/app.py\", line 12, in show\n")
			return
		case "/hidden":
			if who == "" {
				say(404, `{}`)
				return
			}
		case "/refuses":
			say(200, `{"error":"login required"}`)
			return
		case "/spa":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			say(200, "<html>shop</html>")
			return
		case "/keyed":
			if who = map[string]string{"token-of-ann": "ann", "token-of-bob": "bob"}[r.URL.Query().Get("key")]; who == "" {
				say(403, `{}`)
				return
			}
		}
		if who == "" {
			say(401, `{}`)
			return
		}
		switch r.URL.Path {
		case "/me":
			say(200, `{"name":%q,"password_hash":"x"}`, who)
		case "/orders/1001": // does not look at the owner
			say(200, `{"id":"1001","owner":"ann","total":12,"time":%d}`, time.Now().UnixNano())
		case "/invoices/7":
			if who != "ann" {
				say(403, `{}`)
				return
			}
			say(200, `{"id":7}`)
		case "/products/p 1":
			say(200, `{"price":3}`)
		default:
			say(200, `{"for":%q}`, who)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func liveFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func liveOptions(address string) LiveOptions {
	return LiveOptions{Address: address, Token: "token-of-ann", OtherToken: "token-of-bob", Records: map[string]string{"id": "1001"},
		Rate: 100_000, MaxRequests: 500, MaxTime: time.Minute, Agent: "test"}
}

func liveResult(r LiveReport, path, ask string) LiveQuestion {
	for _, route := range r.Routes {
		if route.Path == path {
			for _, q := range route.Questions {
				if q.Ask == ask {
					return q
				}
			}
		}
	}
	return LiveQuestion{}
}

func TestLiveAPI(t *testing.T) {
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	shop := newLiveShop(t, other.URL)
	report, err := TestLive(context.Background(), liveFile(t, liveSpec), liveOptions(shop.URL))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ path, ask, result, why string }{
		{"/me", AskNoSignIn, LiveFine, ""},
		{"/me", AskWrongToken, LiveFine, ""},
		{"/me", AskAnswer, LiveFault, ""},
		{"/open", AskNoSignIn, LiveFault, ""},
		{"/open", AskWrongToken, LiveFault, "everybody"},
		{"/empty", AskNoSignIn, LiveFault, ""},
		{"/careless", AskNoSignIn, LiveFine, ""},
		{"/careless", AskWrongToken, LiveFault, ""},
		{"/orders/{id}", AskOtherUser, LiveFault, ""},
		{"/invoices/{invoice}", AskOtherUser, LiveFine, ""},
		{"/products/{product}", AskOtherUser, LiveUnclear, "--record"},
		{"/items/{item}", AskNoSignIn, LiveNotTested, "--value item="},
		{"/news", AskAnswer, LiveFault, ""},
		{"/old", AskNoSignIn, LiveNotTested, "another address"},
		{"/broken", AskNoSignIn, LiveNotTested, "error"},
		{"/hidden", AskNoSignIn, LiveFine, ""},
		{"/refuses", AskNoSignIn, LiveNotTested, "refusal"},
		{"/spa", AskNoSignIn, LiveNotTested, "web page"},
		{"/keyed", AskWrongToken, LiveFine, ""},
		{"/cert", AskNoSignIn, LiveFine, ""},
		{"/cert", AskWrongToken, LiveNotTested, "kind of sign-in"},
		{"/session/logout", AskNoSignIn, LiveNotTested, "change"},
		{"/deleteUser", AskNoSignIn, LiveNotTested, "change"},
		{"/jobs", AskNoSignIn, LiveNotTested, "change"},
		{"/steered", AskNoSignIn, LiveNotTested, "steers"},
	} {
		if got := liveResult(report, want.path, want.ask); got.Result != want.result || !strings.Contains(got.Why, want.why) {
			t.Errorf("%s %s: %+v, want %s %q", want.path, want.ask, got, want.result, want.why)
		}
	}
	found := map[string]string{}
	for _, f := range report.Findings {
		found[f.Where] += f.Level + " " + f.Text + "|"
	}
	for where, want := range map[string]string{
		"GET /open": "high", "GET /empty": "medium", "GET /careless": "high", "GET /orders/{id}": "high The second", "GET /news": "medium The answer holds fields",
		"GET /broken": "medium The answer shows the inside",
	} {
		if !strings.Contains(found[where], want) {
			t.Errorf("%s: %q, want %q", where, found[where], want)
		}
	}
	for _, quiet := range []string{"/invoices", "/products", "/hidden", "/keyed", "/refuses", "/spa", "/old", "/cert"} {
		for where, text := range found {
			if strings.HasPrefix(where, "GET "+quiet) && !strings.Contains(text, "version of a program") {
				t.Errorf("%s: %s", where, text)
			}
		}
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Text, "version of a program") && f.Level != "low" {
			t.Error(f)
		}
	}
	all := strings.Join(shop.requests(), "\n")
	for _, text := range []string{"POST", "DELETE", "logout", "deleteUser", "/jobs", "/steered", "/v9", "{"} {
		if strings.Contains(all, text) {
			t.Errorf("%q was asked:\n%s", text, all)
		}
	}
	if !strings.Contains(all, "GET /news?day=2026-05-01\n") || !strings.Contains(all, "GET /products/p%201") {
		t.Error(all)
	}
	if elsewhere != 0 || report.Requests != len(shop.requests()) || report.Requests > report.Planned || report.Writing != 1 {
		t.Errorf("elsewhere %d, %d of %d requests, %d writing", elsewhere, report.Requests, report.Planned, report.Writing)
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), "token-of-") || strings.Contains(string(data), LivePlanned+`"`) {
		t.Error(string(data))
	}
	if open, protected := report.Open(); open == 0 || !protected {
		t.Error(open, protected)
	}
}

func TestNamesThatChangeSomething(t *testing.T) {
	for _, path := range []string{"/user/delete", "/deleteUser", "/resetDatabase", "/v1/sendMail", "/user/logoutAll", "/logOut", "/userDelete/{id}", "/createOrder", "/users/add", "/jobs/{id}:cancel", "/delete{id}", "/sign-out"} {
		if !mayChange(path, "") {
			t.Errorf("%s would be asked", path)
		}
	}
	for _, path := range []string{"/orders/{resetToken}", "/files/{data_set_id}", "/settings", "/address", "/payments", "/runners", "/deletedUsers", "/news/updates"} {
		if mayChange(path, "getIt") {
			t.Errorf("%s would not be asked", path)
		}
	}
	if !mayChange("/a", "declineOffer") || !mayChange("/a", "log_off") || mayChange("/a", "listUpdates") {
		t.Error("the operationId is read wrongly")
	}
}

func TestLiveAPILimits(t *testing.T) {
	shop := newLiveShop(t, "http://127.0.0.1:1")
	file := liveFile(t, liveSpec)
	o := liveOptions(shop.URL)
	o.DryRun = true
	if report, err := TestLive(context.Background(), file, o); err != nil || len(shop.requests()) != 0 || report.Planned < 20 || liveResult(report, "/me", AskNoSignIn).Result != LivePlanned {
		t.Errorf("dry run: %v, %d requests, %+v", err, len(shop.requests()), report)
	}
	o.DryRun, o.MaxRequests = false, 3
	report, err := TestLive(context.Background(), file, o)
	if err != nil || len(shop.requests()) != 3 || !strings.Contains(strings.Join(report.Notes, " "), "limit of 3") {
		t.Errorf("%v, %q, %q", err, shop.requests(), report.Notes)
	}
	if open, _ := report.Open(); open < 10 {
		t.Errorf("only %d questions are open", open)
	}

	// A second token that works nowhere proves nothing.
	o = liveOptions(shop.URL)
	o.OtherToken = "token-of-nobody"
	if report, err = TestLive(context.Background(), file, o); err != nil || liveResult(report, "/invoices/{invoice}", AskOtherUser).Result != LiveNotTested {
		t.Errorf("%v %+v", err, liveResult(report, "/invoices/{invoice}", AskOtherUser))
	}

	o = liveOptions(shop.URL)
	o.Skip = []string{"/o*", "/me"}
	before := len(shop.requests())
	if report, err = TestLive(context.Background(), file, o); err != nil {
		t.Fatal(err)
	}
	if asked := strings.Join(shop.requests()[before:], "\n"); strings.Contains(asked, "/o") || strings.Contains(asked, "/me") {
		t.Error(asked)
	}

	calls := 0
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(429) }))
	defer busy.Close()
	if report, err = TestLive(context.Background(), file, liveOptions(busy.URL)); err != nil || calls != 1 || len(report.Findings) != 0 {
		t.Errorf("%v: %d calls, %+v", err, calls, report.Findings)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if _, err = TestLive(context.Background(), file, liveOptions(closed.URL)); err == nil || strings.Contains(err.Error(), "token-of") {
		t.Error(err)
	}
	for _, address := range []string{"", "localhost:80", "ftp://a", "http://u:p@a", "http://a/?b=c", "http://"} {
		if _, err = TestLive(context.Background(), file, liveOptions(address)); err == nil || strings.Contains(err.Error(), "u:p") {
			t.Errorf("%q: %v", address, err)
		}
	}
	o = liveOptions(shop.URL)
	o.OtherToken = o.Token
	if _, err = TestLive(context.Background(), file, o); err == nil {
		t.Error("the same token twice")
	}
}

// The path of a file must not lead to another host.
func TestLiveAPIKeepsHost(t *testing.T) {
	shop := newLiveShop(t, "")
	for _, path := range []string{"@elsewhere.example/a", "/../a", "/a?b", ".elsewhere.example/"} {
		spec := fmt.Sprintf("openapi: 3.0.3\npaths: {%q: {get: {security: [], responses: {}}}}\n", path)
		report, err := TestLive(context.Background(), liveFile(t, spec), liveOptions(shop.URL))
		if err != nil || report.Requests != 0 || liveResult(report, path, AskAnswer).Result != LiveNotTested {
			t.Errorf("%s: %v %+v", path, err, report)
		}
	}
	for status, want := range map[int]string{200: LiveFault, 401: LiveFine, 403: LiveFine, 404: LiveNotTested, 400: LiveNotTested, 500: LiveNotTested, 302: LiveNotTested, 408: LiveNotTested} {
		if got, _ := (liveAnswer{status: status, body: []byte(`{"a":1}`)}).judge(&liveCall{}, false); got != want {
			t.Errorf("%d: %s", status, got)
		}
	}
	for status, want := range map[int]string{404: LiveFine, 302: LiveFine, 400: LiveFine, 503: LiveNotTested} {
		if got, _ := (liveAnswer{status: status}).judge(&liveCall{}, true); got != want {
			t.Errorf("%d beside a good answer: %s", status, got)
		}
	}
	if !sameRecord([]byte(`{"a":1,"b":[2,3],"t":1}`), []byte(`{"a":1,"b":[2,3],"t":2}`)) || sameRecord([]byte(`{"ok":true,"data":{"a":1,"b":2}}`), []byte(`{"ok":true,"data":null}`)) {
		t.Error("records are compared wrongly")
	}
}

// Each kind of sign-in goes where the file says, and nowhere into the report.
func TestLiveAPISignIns(t *testing.T) {
	spec := `openapi: 3.1.0
components:
  securitySchemes:
    basic: {type: http, scheme: Basic}
    cookie: {type: apiKey, in: cookie, name: sid}
    query: {type: apiKey, in: query, name: key}
paths:
  /basic: {get: {security: [{basic: []}], responses: {'200': {description: a}}}}
  /cookie: {get: {security: [{cookie: []}], responses: {'200': {description: a}}}}
  /query: {get: {security: [{query: []}], responses: {'200': {description: a}}}}
  /head: {head: {security: [{basic: []}], responses: {'200': {description: a}}}, post: {responses: {'200': {description: a}}}}
  /plain: {get: {security: [], responses: {'200': {description: a}}}}
`
	file := liveFile(t, spec)
	methods := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods[r.Method+" "+r.URL.Path] = true
		ok := r.URL.Path == "/plain" || r.URL.Path == "/head"
		switch r.URL.Path {
		case "/basic":
			name, secret, _ := r.BasicAuth()
			ok = name == "ann" && secret == "pass-of-ann"
		case "/cookie":
			sent, err := r.Cookie("sid")
			ok = err == nil && sent.Value == "ann:pass-of-ann"
		case "/query":
			ok = r.URL.Query().Get("key") == "ann:pass-of-ann"
		}
		w.Header()["Content-Type"] = nil // Go would guess one
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"a":1}`)
	}))
	defer server.Close()
	o := liveOptions(server.URL)
	o.Token, o.OtherToken = "ann:pass-of-ann", ""
	report, err := TestLive(context.Background(), file, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/basic", "/cookie", "/query"} {
		if none, wrong, own := liveResult(report, path, AskNoSignIn), liveResult(report, path, AskWrongToken), liveResult(report, path, AskAnswer); none.Result != LiveFine || wrong.Result != LiveFine || own.Status != 200 {
			t.Errorf("%s: %+v %+v %+v", path, none, wrong, own)
		}
	}
	if got := liveResult(report, "/head", AskNoSignIn); got.Result != LiveFault || !methods["HEAD /head"] || methods["GET /head"] || methods["POST /head"] {
		t.Errorf("%+v %v", got, methods)
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), "pass-of-ann") || !strings.Contains(string(data), "no content type") {
		t.Error(string(data))
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	o.Address, o.Skip = closed.URL, []string{"/basic", "/cookie", "/head", "/plain"}
	if _, err = TestLive(context.Background(), file, o); err == nil || strings.Contains(err.Error(), "pass-of-ann") || strings.Contains(err.Error(), wrongToken) {
		t.Errorf("the key of the address is shown, or nothing failed: %v", err)
	}
}

// A token must not cross the internet in the clear. 192.0.2.1 is an address of
// examples that belongs to nobody, and no request is made.
func TestLiveAPIKeepsTokensOffTheInternet(t *testing.T) {
	for _, c := range []struct {
		base, token string
		refused     bool
	}{{"http://a", "x", true}, {"http://a", "", false}, {"https://a", "x", false}} {
		base, err := liveBase(c.base)
		if err != nil {
			t.Fatal(err)
		}
		run := newLiveRun(LiveOptions{Token: c.token}, base)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		conn, err := run.client.Transport.(*http.Transport).DialContext(ctx, "tcp", "192.0.2.1:80")
		cancel()
		if conn != nil {
			conn.Close()
		}
		if got := err != nil && strings.Contains(err.Error(), "without encryption"); got != c.refused {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
