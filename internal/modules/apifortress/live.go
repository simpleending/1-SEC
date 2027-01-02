package apifortress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// TestLive asks an application the questions that its OpenAPI file raises. It
// only reads: GET, and HEAD where the file has nothing else. It talks to the one
// host that the user typed, follows no redirect and sends no attack.

const (
	maxLiveAnswer = 1 << 20
	maxLiveBytes  = 64 << 20
	liveTimeout   = 10 * time.Second
	liveFailures  = 5 // this many requests in a row without an answer end the test

	wrongToken = "1sec-api-test-wrong-token" // #nosec G101 -- it is meant to open nothing
)

// LiveOptions says where to ask, as whom and how much.
type LiveOptions struct {
	Address     string
	Token       string            // of a test user
	OtherToken  string            // of a second test user
	Values      map[string]string // parameter -> value
	Records     map[string]string // the same, for records that only the first user may read
	Skip        []string          // paths of the file; a * at the end stands for the rest
	Rate        float64           // requests per second
	MaxRequests int
	MaxTime     time.Duration
	Roots       *x509.CertPool
	Agent       string
	DryRun      bool
}

// LiveReport is the result. What could not be asked is "not tested", never fine.
type LiveReport struct {
	File     string        `json:"file"`
	Address  string        `json:"address"`
	DryRun   bool          `json:"dry_run"`
	Planned  int           `json:"planned_requests"` // at most
	Requests int           `json:"requests"`
	Findings []SpecFinding `json:"findings"`
	Routes   []LiveRoute   `json:"routes"`
	Writing  int           `json:"writing_operations"` // never asked
	Notes    []string      `json:"notes"`
}

// LiveRoute is one operation that reads.
type LiveRoute struct {
	Method    string         `json:"method"`
	Path      string         `json:"path"`
	Asked     string         `json:"asked,omitempty"` // path and query of the request
	SignIn    string         `json:"sign_in"`         // demanded, public or not said
	Left      bool           `json:"left_out,omitempty"`
	Questions []LiveQuestion `json:"questions"`
}

// LiveQuestion is one thing that was asked about a route.
type LiveQuestion struct {
	Ask    string `json:"ask"`
	Result string `json:"result"`
	Status int    `json:"status,omitempty"`
	Why    string `json:"why,omitempty"`
}

// The questions and their results.
const (
	AskNoSignIn   = "without a sign-in"
	AskWrongToken = "with a wrong token" // #nosec G101 -- a question, not a token
	AskOtherUser  = "as the second user"
	AskAnswer     = "what the answer holds"

	LiveFine      = "fine"
	LiveFault     = "fault"
	LiveUnclear   = "unclear" // a person has to decide
	LiveNotTested = "not tested"
	LivePlanned   = "planned"
)

// Open counts the questions about protected routes that got no clear result.
// protected is false when the file protects nothing that can be read.
func (r LiveReport) Open() (open int, protected bool) {
	for _, route := range r.Routes {
		if route.SignIn != "demanded" || route.Left {
			continue
		}
		protected = true
		for _, q := range route.Questions {
			if q.Ask != AskAnswer && (q.Result == LiveNotTested || q.Result == LiveUnclear) {
				open++
			}
		}
	}
	return open, protected
}

// liveSignIn is the way a token is sent.
type liveSignIn struct{ in, name, form string }

// liveCall is a prepared request and what came back.
type liveCall struct {
	route   *LiveRoute
	op      *apiOperation
	address string
	headers http.Header
	how     *liveSignIn
	private bool // names a record that only the first user may read
	record  bool // names any single record
	html    bool // the file promises a web page

	none, wrong, first liveAnswer
}

type liveAnswer struct {
	asked  bool
	status int
	header http.Header
	body   []byte
	why    string // why there is no answer
}

// Routes with these words in their name change something in many applications,
// although they are read.
const changingWords = `(?i:log[_-]?out|log[_-]?off|sign[_-]?out|sign[_-]?off|delete|remove|destroy|purge|clear|reset|revoke|unsubscribe|deactivate|disable|activate|enable|cancel|confirm|approve|accept|reject|decline|start|stop|restart|shutdown|reboot|run|execute|trigger|send|resend|rotate|flush|migrate|create|update|set|add|import|pay|checkout|publish)(?:[^a-z]|$)`

var (
	changesByPath = regexp.MustCompile(`(?:^|[/_.:-])` + changingWords)
	changesByName = regexp.MustCompile(`^` + changingWords)
	pathParameter = regexp.MustCompile(`\{[^}]*\}`)
	innerWord     = regexp.MustCompile(`([a-z0-9])([A-Z])`) // the second word of userDelete
	// These head lines steer servers and proxies, or turn a GET into something else.
	steeringHeader = regexp.MustCompile(`(?i)^(?:host|connection|content-length|transfer-encoding|te|trailer|upgrade|expect|proxy-.*|x-http-method.*|x-method-override|x-original-.*|x-rewrite-.*|x-forwarded-.*|forwarded)$`)
	versionNumber  = regexp.MustCompile(`\d+\.\d+`)
)

// TestLive reads the file, asks the application and judges the answers. With
// DryRun it only says what it would ask.
func TestLive(ctx context.Context, file string, o LiveOptions) (LiveReport, error) {
	report := LiveReport{File: file, DryRun: o.DryRun, Findings: []SpecFinding{}, Routes: []LiveRoute{}, Notes: []string{}}
	s, err := loadAPISchema(file)
	if err != nil {
		return report, err
	}
	base, err := liveBase(o.Address)
	if err != nil {
		return report, err
	}
	for _, token := range []string{o.Token, o.OtherToken} {
		if strings.ContainsFunc(token, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return report, errors.New("a token holds a line break or another control character")
		}
	}
	if o.OtherToken != "" && (o.Token == "" || o.Token == o.OtherToken) {
		return report, errors.New("the second user needs a token of its own beside that of the first user")
	}
	report.Address = base.String()
	calls, err := s.livePlan(&report, base, o)
	if err != nil {
		return report, err
	}
	known := s.allParameterNames()
	for _, given := range []map[string]string{o.Values, o.Records} {
		for name := range given {
			if !slices.Contains(known, name) {
				report.Notes = append(report.Notes, fmt.Sprintf("No route of the file has a parameter %q.", safeName(name)))
			}
		}
	}
	slices.Sort(report.Notes)
	if bases := slices.DeleteFunc(serverBasePaths(s.doc["servers"]), func(b string) bool { return b == "" }); len(bases) > 0 && base.Path == "" {
		report.Notes = append(report.Notes, fmt.Sprintf("The file names the start path %s. Put it behind the address if your routes stand below it.", core.PlainText(bases[0], 100)))
	}
	silent := 0
	for _, route := range report.Routes {
		if route.SignIn == "not said" {
			silent++
		}
	}
	if silent > 0 {
		report.Notes = append(report.Notes, fmt.Sprintf("For %d routes that read, the file says nothing about a sign-in, so nobody can say whether they may be open. See 1sec api check.", silent))
	}
	if o.Token == "" {
		report.Notes = append(report.Notes, "No token was given, so nobody looked at what protected routes send to a user who is signed in.")
	} else if o.OtherToken == "" {
		report.Notes = append(report.Notes, "No token of a second user was given, so nobody asked whether users can read the records of others.")
	}
	if o.DryRun {
		return report, nil
	}

	run := newLiveRun(o, base)
	ctx, cancel := context.WithTimeout(ctx, o.MaxTime)
	defer cancel()
	live := &liveTest{schema: s, run: run, report: &report, o: o, places: map[string][]string{}}
	for _, call := range calls {
		live.route(ctx, call)
	}
	live.otherUser(ctx, calls)
	live.everywhere()
	report.Requests = run.sent
	if run.sent > 0 && run.answered == 0 {
		return report, fmt.Errorf("%s gave no answer: %s", report.Address, run.last)
	}
	if run.stopped != "" {
		report.Notes = append(report.Notes, "The test ended early: "+run.stopped+".")
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	slices.SortStableFunc(report.Findings, func(a, b SpecFinding) int { return rank[a.Level] - rank[b.Level] })
	return report, nil
}

// liveBase checks the address that the user typed.
func liveBase(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("the address must look like http://localhost:8080 or https://test.example.com/api")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the address may hold no user, password, ? or #")
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
	return u, nil
}

func (s *apiSchema) allParameterNames() []string {
	var names []string
	for _, route := range s.routes {
		for _, op := range route.ops {
			for _, p := range op.params {
				names = append(names, p.name)
			}
		}
	}
	return names
}

// mayChange goes by the name of a route and its operationId. The names of
// parameters say nothing about it.
func mayChange(path, id string) bool {
	path = innerWord.ReplaceAllString(pathParameter.ReplaceAllString(path, "{}"), "$1-$2")
	return changesByPath.MatchString(path) || changesByName.MatchString(id)
}

// livePlan prepares one request for each operation that reads.
func (s *apiSchema) livePlan(report *LiveReport, base *url.URL, o LiveOptions) ([]*liveCall, error) {
	var calls []*liveCall
	paths, _ := s.doc["paths"].(map[string]any)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item, err := s.resolveObject(paths[path])
		if err != nil {
			continue
		}
		for _, method := range httpMethods {
			if _, ok := item[method].(map[string]any); ok && method != "get" && method != "head" && method != "options" && method != "trace" {
				report.Writing++
			}
		}
		method := "get"
		node, ok := item[method].(map[string]any)
		if !ok {
			method = "head"
			if node, ok = item[method].(map[string]any); !ok {
				continue
			}
		}
		op, err := s.parseOperation(node, nil, map[string]bool{}, map[string]bool{})
		if err != nil {
			return nil, err
		}
		call := &liveCall{route: &LiveRoute{Method: strings.ToUpper(method), Path: path}, op: op}
		call.route.SignIn, call.how = s.liveSignIn(node, op)
		call.html = s.promisesPage(node)
		why := ""
		id, _ := node["operationId"].(string)
		switch {
		case slices.ContainsFunc(o.Skip, func(skip string) bool {
			start, open := strings.CutSuffix(skip, "*")
			return skip == path || open && strings.HasPrefix(path, start)
		}):
			why, call.route.Left = "you left it out", true
		case mayChange(path, id):
			why = "its name says that it may change something"
		default:
			why = s.fillCall(call, base, path, item, node, o)
		}
		asks := []string{AskAnswer}
		if call.route.SignIn == "demanded" {
			asks = []string{AskNoSignIn, AskWrongToken}
			if o.OtherToken != "" && call.record {
				asks = append(asks, AskOtherUser)
			}
			if o.Token != "" {
				asks = append(asks, AskAnswer)
			}
		}
		for _, ask := range asks {
			q := LiveQuestion{Ask: ask, Result: LivePlanned}
			switch {
			case why != "":
				q.Result, q.Why = LiveNotTested, why
			case call.route.SignIn == "demanded" && ask != AskNoSignIn && call.how == nil:
				q.Result, q.Why = LiveNotTested, "this command cannot send the kind of sign-in that the file names"
			default:
				report.Planned++
			}
			call.route.Questions = append(call.route.Questions, q)
		}
		report.Routes = append(report.Routes, LiveRoute{}) // filled at the end of the loop
		calls = append(calls, call)
	}
	for i, call := range calls {
		report.Routes[i] = *call.route
		call.route = &report.Routes[i]
	}
	if o.OtherToken != "" {
		report.Planned += proofCalls
	}
	return calls, nil
}

// liveSignIn says what the file demands, and how a token is sent.
func (s *apiSchema) liveSignIn(node map[string]any, op *apiOperation) (string, *liveSignIn) {
	raw, said := node["security"]
	if !said {
		raw, said = s.doc["security"]
	}
	if !op.signIn.demanded {
		if said {
			return "public", nil
		}
		return "not said", nil
	}
	components, _ := s.doc["components"].(map[string]any)
	known, _ := components["securitySchemes"].(map[string]any)
	list, _ := raw.([]any)
	for _, entry := range list {
		option, _ := entry.(map[string]any)
		if len(option) != 1 { // two proofs at once
			continue
		}
		for name := range option {
			scheme, err := s.resolveObject(known[name])
			if err != nil {
				continue
			}
			kind, _ := scheme["type"].(string)
			form, _ := scheme["scheme"].(string)
			form = strings.ToLower(form)
			switch kind = strings.ToLower(kind); {
			case kind == "apikey":
				in, _ := scheme["in"].(string)
				field, _ := scheme["name"].(string)
				if in = strings.ToLower(in); field != "" && slices.Contains([]string{"header", "query", "cookie"}, in) && !steeringHeader.MatchString(field) {
					return "demanded", &liveSignIn{in, field, ""}
				}
			case kind == "http" && form == "basic":
				return "demanded", &liveSignIn{"header", "Authorization", "basic"}
			case kind == "http" && form == "bearer", kind == "oauth2", kind == "openidconnect":
				return "demanded", &liveSignIn{"header", "Authorization", "bearer"}
			}
		}
	}
	return "demanded", nil
}

// promisesPage says whether the file itself names a web page as an answer.
func (s *apiSchema) promisesPage(node map[string]any) bool {
	answers, _ := node["responses"].(map[string]any)
	for _, raw := range answers {
		answer, err := s.resolveObject(raw)
		if err != nil {
			continue
		}
		content, _ := answer["content"].(map[string]any)
		for media := range content {
			if media = strings.ToLower(media); strings.Contains(media, "html") || strings.HasPrefix(media, "*/") {
				return true
			}
		}
	}
	return false
}

// fillCall puts values into an address. It gives the reason when that fails.
func (s *apiSchema) fillCall(call *liveCall, base *url.URL, path string, item, node map[string]any, o LiveOptions) string {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\\") || slices.Contains(strings.Split(path, "/"), "..") {
		return "its path cannot be asked for"
	}
	params := map[string]map[string]any{}
	for _, raw := range []any{item["parameters"], node["parameters"]} { // the second overrules the first
		list, _ := raw.([]any)
		for _, entry := range list {
			p, err := s.resolveObject(entry)
			if err != nil {
				return "one of its parameters cannot be read"
			}
			name, _ := p["name"].(string)
			in, _ := p["in"].(string)
			params[in+" "+name] = p
		}
	}
	values := map[string]string{}
	query := url.Values{}
	call.headers = http.Header{}
	for _, key := range slices.Sorted(maps.Keys(params)) {
		p := params[key]
		in, name, _ := strings.Cut(key, " ")
		if call.how != nil && in == call.how.in && strings.EqualFold(name, call.how.name) ||
			in == "header" && slices.Contains([]string{"accept", "content-type", "authorization"}, strings.ToLower(name)) {
			continue // the sign-in, or a name that OpenAPI itself keeps out
		}
		record, private := o.Records[name]
		given, named := o.Values[name]
		if required, _ := p["required"].(bool); !required && in != "path" && !private && !named {
			continue
		}
		value, known := record, private
		if !known {
			value, known = given, named
		}
		if style, _ := p["style"].(string); !known && (style == "" || style == "simple" || style == "form") {
			value, known = s.exampleOf(p)
		}
		if !known {
			return fmt.Sprintf("no value for %q: give one with --value %s=...", safeName(name), safeName(name))
		}
		if value == "" || value == "." || value == ".." || len(value) > 500 || strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return fmt.Sprintf("the value for %q cannot be used in an address", safeName(name))
		}
		call.private = call.private || private
		call.record = call.record || private || in == "path"
		switch {
		case in == "path":
			values[name] = url.PathEscape(value)
		case in == "query" && name != "_method":
			query.Set(name, value)
		case in == "header" && !steeringHeader.MatchString(name):
			call.headers.Set(name, value)
		case in == "cookie":
			call.headers.Add("Cookie", (&http.Cookie{Name: name, Value: value}).String())
		default:
			return fmt.Sprintf("the parameter %q steers the server and is not sent", safeName(name))
		}
	}
	missing := ""
	filled := templateName.ReplaceAllStringFunc(path, func(part string) string {
		value, ok := values[part[1:len(part)-1]]
		if !ok {
			missing = part
		}
		return value
	})
	if missing != "" {
		return fmt.Sprintf("the file does not describe %s", core.PlainText(missing, 60))
	}
	u, err := url.Parse(strings.TrimSuffix(base.String(), "/") + filled)
	if err != nil || u.Host != base.Host || u.Scheme != base.Scheme || u.User != nil {
		return "its path cannot be asked for"
	}
	u.RawQuery = query.Encode()
	call.address, call.route.Asked = u.String(), u.RequestURI()
	return ""
}

// exampleOf finds a value that the file itself gives for a parameter.
func (s *apiSchema) exampleOf(p map[string]any) (string, bool) {
	tries := []any{p["example"]}
	examples, _ := p["examples"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(examples)) {
		if one, err := s.resolveObject(examples[name]); err == nil {
			tries = append(tries, one["value"])
		}
	}
	if schema, err := s.resolveObject(p["schema"]); err == nil {
		tries = append(tries, schema["example"])
		list, _ := schema["examples"].([]any)
		tries = append(append(tries, list...), schema["default"], schema["const"])
		list, _ = schema["enum"].([]any)
		tries = append(tries, list...)
	}
	for _, v := range tries {
		switch v := v.(type) {
		case string:
			if v != "" {
				return v, true
			}
		case bool, int, int64, uint64:
			return fmt.Sprint(v), true
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64), true
		case time.Time: // YAML reads a bare date as one
			if v.Equal(v.Truncate(24 * time.Hour)) {
				return v.Format(time.DateOnly), true
			}
			return v.Format(time.RFC3339), true
		}
	}
	return "", false
}

// liveRun sends the requests, one at a time.
type liveRun struct {
	client         *http.Client
	o              LiveOptions
	next           time.Time
	sent, answered int
	failed         int
	bytes          int64
	stopped, last  string
}

func newLiveRun(o LiveOptions, base *url.URL) *liveRun {
	// The test looks at the address that is dialed: a token must not cross the
	// internet in the clear. There is no proxy, because it would see the tokens.
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if at := to.Addr().Unmap(); base.Scheme == "http" && o.Token != "" && !at.IsLoopback() && !at.IsPrivate() && !at.IsLinkLocalUnicast() {
			return errors.New("a token would cross the internet without encryption; use https")
		}
		return nil
	}}
	return &liveRun{o: o, client: &http.Client{
		Timeout: liveTimeout,
		// A new connection for each request: Go repeats a request by itself only on a used one.
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true,
			MaxResponseHeaderBytes: 64 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.Roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (r *liveRun) ask(ctx context.Context, call *liveCall, token string) liveAnswer {
	a := liveAnswer{asked: true}
	switch {
	case r.stopped != "":
	case r.sent >= r.o.MaxRequests:
		r.stopped = fmt.Sprintf("the limit of %d requests is reached", r.o.MaxRequests)
	case r.bytes >= maxLiveBytes:
		r.stopped = "the answers are too large together"
	case r.failed >= liveFailures:
		r.stopped = fmt.Sprintf("%d requests in a row got no answer", liveFailures)
	default:
		timer := time.NewTimer(time.Until(r.next))
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		if ctx.Err() != nil {
			r.stopped = "the time is over, or it was stopped"
		}
	}
	if r.stopped != "" {
		a.why = r.stopped
		return a
	}
	request, err := http.NewRequestWithContext(ctx, call.route.Method, call.address, nil)
	if err != nil {
		a.why = "its address cannot be asked for"
		return a
	}
	request.Header = call.headers.Clone()
	request.Header.Set("User-Agent", r.o.Agent)
	request.Header.Set("Accept", "application/json, */*;q=0.5")
	if token != "" {
		call.how.sign(request, token)
	}
	r.next = time.Now().Add(time.Duration(float64(time.Second) / r.o.Rate))
	r.sent++
	response, err := r.client.Do(request)
	if err != nil {
		r.failed++
		var outer *url.Error // its text holds the whole address, and with it perhaps a key
		if errors.As(err, &outer) {
			err = outer.Err
		}
		if a.why = core.PlainText(err.Error(), 200); errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			a.why = "no answer in time"
		}
		r.last = a.why
		return a
	}
	defer response.Body.Close()
	r.answered++
	r.failed = 0
	// A part is enough: the status is already the answer to most questions.
	a.body, _ = io.ReadAll(io.LimitReader(response.Body, maxLiveAnswer))
	r.bytes += int64(len(a.body))
	a.status, a.header = response.StatusCode, response.Header
	if a.status == http.StatusTooManyRequests {
		r.stopped = "the server asks to slow down (429); wait, then try again with a lower --rate"
		a.why = r.stopped
	}
	return a
}

func isTimeout(err error) bool {
	var late net.Error
	return errors.As(err, &late) && late.Timeout()
}

func (h *liveSignIn) sign(request *http.Request, token string) {
	switch {
	case h.form == "basic":
		if token == wrongToken {
			token = "1sec-api-test:wrong"
		}
		request.Header.Set(h.name, "Basic "+base64.StdEncoding.EncodeToString([]byte(token)))
	case h.form == "bearer":
		request.Header.Set(h.name, "Bearer "+strings.TrimPrefix(token, "Bearer "))
	case h.in == "header":
		request.Header.Set(h.name, token)
	case h.in == "cookie":
		request.Header.Add("Cookie", h.name+"="+token)
	case h.in == "query":
		query := request.URL.Query()
		query.Set(h.name, token)
		request.URL.RawQuery = query.Encode()
	}
}

func (a liveAnswer) page() bool {
	kind, _, _ := mime.ParseMediaType(a.header.Get("Content-Type"))
	return strings.Contains(kind, "html")
}

// judge reads an answer to somebody who should be refused. works says that the
// first user got data at the same address, so the address itself is right.
func (a liveAnswer) judge(call *liveCall, works bool) (result, why string) {
	switch {
	case a.why != "":
		return LiveNotTested, a.why
	case a.status >= 200 && a.status <= 299:
		text, _ := core.ScanText(string(a.body), core.LongText)
		if len(a.body) < 4<<10 && saysNo.MatchString(text) {
			return LiveNotTested, fmt.Sprintf("it answered %d, but the text reads like a refusal", a.status)
		}
		if a.page() && !call.html {
			return LiveNotTested, fmt.Sprintf("it answered %d with a web page that the file does not name, perhaps the sign-in page", a.status)
		}
		return LiveFault, ""
	case a.status == 401 || a.status == 403, works && a.status >= 300 && a.status < 500 && a.status != 408:
		return LiveFine, ""
	case a.status == 404 || a.status == 410:
		return LiveNotTested, fmt.Sprintf("it answered %d: nothing is there. Is the address right, and the value a real one?", a.status)
	case a.status < 400:
		return LiveNotTested, fmt.Sprintf("it answered %d and names another address, which is not followed", a.status)
	case a.status >= 500:
		return LiveNotTested, fmt.Sprintf("it answered %d: the server had an error", a.status)
	}
	return LiveNotTested, fmt.Sprintf("it answered %d, which says nothing about the sign-in", a.status)
}

func (a liveAnswer) hasData() bool {
	return !slices.Contains([]string{"", "{}", "[]", "null", `""`}, strings.TrimSpace(string(a.body)))
}

type liveTest struct {
	schema *apiSchema
	run    *liveRun
	report *LiveReport
	o      LiveOptions
	places map[string][]string // one cause for many routes: text -> routes
}

func (t *liveTest) add(level string, call *liveCall, text, advice string) {
	t.report.Findings = append(t.report.Findings, SpecFinding{level, call.route.Method + " " + call.route.Path, text, advice})
}

func (c *liveCall) set(ask string, status int, result, why string) {
	for i := range c.route.Questions {
		if q := &c.route.Questions[i]; q.Ask == ask && q.Result == LivePlanned {
			q.Status, q.Result, q.Why = status, result, why
		}
	}
}

func (t *liveTest) route(ctx context.Context, call *liveCall) {
	if call.address == "" {
		return
	}
	call.none = t.run.ask(ctx, call, "")
	if call.route.SignIn != "demanded" {
		t.answer(call, call.none)
		return
	}
	if result, _ := call.none.judge(call, false); result == LiveFault {
		level, more := "high", "The answer held data."
		if !call.none.hasData() {
			level, more = "medium", "The answer itself was empty."
		}
		t.add(level, call, fmt.Sprintf("It answered %d without any sign-in, although the file demands one. %s", call.none.status, more), "Check the sign-in of this route.")
		call.set(AskNoSignIn, call.none.status, LiveFault, "")
		call.set(AskWrongToken, 0, LiveFault, "it answers everybody")
		call.set(AskOtherUser, 0, LiveFault, "it answers everybody")
		t.answer(call, call.none)
		return
	}
	works := false
	if call.how != nil {
		call.wrong = t.run.ask(ctx, call, wrongToken)
		if t.o.Token != "" {
			call.first = t.run.ask(ctx, call, t.o.Token)
			result, _ := call.first.judge(call, false)
			works = result == LiveFault // for the first user, data is what we hope for
		}
	}
	result, why := call.none.judge(call, works)
	call.set(AskNoSignIn, call.none.status, result, why)
	if call.how == nil {
		return
	}
	result, why = call.wrong.judge(call, works)
	call.set(AskWrongToken, call.wrong.status, result, why)
	if result == LiveFault {
		level := "high"
		if !call.wrong.hasData() {
			level = "medium"
		}
		t.add(level, call, fmt.Sprintf("It answered %d to a token that is plainly wrong.", call.wrong.status), "The application looks whether a token is there, but not whether it is right. Check it on every request.")
	}
	t.answer(call, call.first)
	if !works {
		call.first = liveAnswer{}
		call.set(AskOtherUser, 0, LiveNotTested, "the first user got no data here")
	}
}

// answer looks at what a route sends to somebody who may read it.
func (t *liveTest) answer(call *liveCall, a liveAnswer) {
	t.looks(call, a)
	where := call.route.Method + " " + call.route.Path
	if !a.asked {
		return
	}
	if a.why != "" || a.status < 200 || a.status > 299 {
		_, why := a.judge(call, false)
		if a.status == 401 || a.status == 403 {
			why = fmt.Sprintf("it answered %d: the token was refused", a.status)
			if call.route.SignIn != "demanded" {
				why = fmt.Sprintf("it answered %d, although the file demands no sign-in", a.status)
			}
		}
		call.set(AskAnswer, a.status, LiveNotTested, why)
		return
	}
	schema := call.op.answer(a.status)
	value, _, err := decodeStrictJSON(a.body)
	switch {
	case schema == nil:
		call.set(AskAnswer, a.status, LiveNotTested, "the file does not say what this answer holds")
		return
	case err != nil:
		call.set(AskAnswer, a.status, LiveNotTested, "the answer is not the JSON that the file promises")
		return
	}
	found := map[string]bool{}
	t.schema.undeclaredFields([]any{schema}, value, "", 0, found)
	if len(found) == 0 {
		call.set(AskAnswer, a.status, LiveFine, "")
		return
	}
	level := "low"
	var fields []string
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if found[name] || privateField.MatchString(name[strings.LastIndexByte(name, '.')+1:]) {
			level = "medium"
			fields = append([]string{name}, fields...)
		} else {
			fields = append(fields, name)
		}
	}
	more := ""
	if len(fields) > maxAnswerFields {
		more = fmt.Sprintf(" and %d more", len(fields)-maxAnswerFields)
		fields = fields[:maxAnswerFields]
	}
	call.set(AskAnswer, a.status, LiveFault, "")
	t.report.Findings = append(t.report.Findings, SpecFinding{level, where,
		"The answer holds fields that the file does not name or calls writeOnly: " + strings.Join(fields, ", ") + more + ".",
		"Leave them out of the answer, or add them to the file if they are right."})
}

// looks notes what all answers of an application tend to have in common.
func (t *liveTest) looks(call *liveCall, a liveAnswer) {
	where := call.route.Method + " " + call.route.Path
	for _, seen := range []liveAnswer{call.none, call.wrong, a} {
		if seen.header == nil {
			continue
		}
		note := func(text string) {
			if !slices.Contains(t.places[text], where) {
				t.places[text] = append(t.places[text], where)
			}
		}
		for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
			if value := seen.header.Get(name); versionNumber.MatchString(value) {
				note(fmt.Sprintf("version\x00The head line %s tells the version of a program: %s.", name, core.PlainText(value, 60)))
			}
		}
		if len(seen.body) == 0 {
			continue
		}
		if seen.header.Get("Content-Type") == "" {
			note("type\x00The answer has no content type, so a browser guesses what it is.")
		}
		text, _ := core.ScanText(string(seen.body), core.LongText)
		if phpError.MatchString(text) || seen.status >= 400 && (databaseError.MatchString(text) || programLine.MatchString(text)) {
			note("error\x00The answer shows the inside of an error, such as file names, lines of the program or a message of the database.")
		}
	}
}

func (t *liveTest) everywhere() {
	advice := map[string][2]string{
		"version": {"low", "Leave the version out. It tells a visitor which known weaknesses to try."},
		"type":    {"low", "Send a Content-Type, such as application/json, with every answer."},
		"error":   {"medium", "Write such details into your own log and send a short message."},
	}
	for _, key := range slices.Sorted(maps.Keys(t.places)) {
		kind, text, _ := strings.Cut(key, "\x00")
		where := t.places[key][0]
		if more := len(t.places[key]) - 1; more > 0 {
			where += fmt.Sprintf(" and %d more", more)
		}
		t.report.Findings = append(t.report.Findings, SpecFinding{advice[kind][0], where, text, advice[kind][1]})
	}
}

// proofCalls is how often the second token is tried where every user may read.
const proofCalls = 3

// otherUser asks for the records of the first user with the second token. A
// refusal counts only when that token is known to work.
func (t *liveTest) otherUser(ctx context.Context, calls []*liveCall) {
	if t.o.OtherToken == "" {
		return
	}
	works, tried := false, 0
	for _, call := range calls {
		if call.first.status != 0 && !call.record && !works && tried < proofCalls && call.wrong.status != call.first.status {
			tried++
			result, _ := t.run.ask(ctx, call, t.o.OtherToken).judge(call, false)
			works = result == LiveFault
		}
	}
	answers := map[*liveCall]liveAnswer{}
	for _, call := range calls {
		if call.first.status == 0 || !call.record {
			continue
		}
		a := t.run.ask(ctx, call, t.o.OtherToken)
		answers[call] = a
		result, _ := a.judge(call, true)
		// The wrong token got another refusal, so this one was recognised.
		works = works || result == LiveFault || result == LiveFine && call.wrong.status != 0 && a.status != call.wrong.status
	}
	for _, call := range calls {
		a, asked := answers[call]
		if !asked {
			continue
		}
		result, why := a.judge(call, true)
		switch {
		case result == LiveFine && !works:
			result, why = LiveNotTested, "the second token was refused everywhere, so nobody knows whether it works"
		case result != LiveFault:
		case !call.first.hasData() || !a.hasData():
			result, why = LiveUnclear, "one of the two answers was empty"
		case !sameRecord(call.first.body, a.body):
			result, why = LiveUnclear, "the second user got an answer too, but another one; look at it yourself"
		case !call.private:
			result, why = LiveUnclear, "both users got the same record. If only the first one may read it, name its value with --record"
		default:
			t.add("high", call, "The second test user got the record of the first one.", "Check on every request whether the record belongs to the person who asks.")
		}
		call.set(AskOtherUser, a.status, result, why)
	}
}

// sameRecord says whether at least half of the values of one answer stand in the
// other at the same place. Times and request numbers may differ.
func sameRecord(a, b []byte) bool {
	if string(a) == string(b) {
		return true
	}
	one, two := map[string]bool{}, map[string]bool{}
	for i, body := range [][]byte{a, b} {
		value, _, err := decodeStrictJSON(body)
		if err != nil {
			return false
		}
		recordValues(value, "", []map[string]bool{one, two}[i])
	}
	same := 0
	for value := range one {
		if two[value] {
			same++
		}
	}
	return len(one) > 0 && same*2 >= len(one)
}

func recordValues(value any, at string, into map[string]bool) {
	if len(into) > 5000 {
		return
	}
	switch value := value.(type) {
	case map[string]any:
		for name, child := range value {
			recordValues(child, at+"."+name, into)
		}
	case []any:
		for i, child := range value {
			recordValues(child, at+"["+strconv.Itoa(i)+"]", into)
		}
	case nil:
	default:
		text, _ := json.Marshal(value)
		into[at+"="+string(text)] = true
	}
}
