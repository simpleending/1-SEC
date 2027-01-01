package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/apifortress"
	"github.com/1sec-project/1sec/internal/modules/injection"
)

type doorTest struct {
	*door
	mu     sync.Mutex
	events []*core.SecurityEvent
	shield *injection.Shield
	alerts *core.AlertPipeline
}

func openDoor(t testing.TB, cfg core.WebDoorConfig, settings map[string]any) *doorTest {
	t.Helper()
	engine := testEngine()
	cfg.Enabled = true
	engine.Config.WebDoor = cfg
	engine.Config.Modules = map[string]core.ModuleConfig{"injection_shield": {Enabled: true, Settings: settings}, "api_fortress": {Enabled: true}}
	d := &doorTest{shield: injection.New(), alerts: core.NewAlertPipeline(zerolog.Nop(), 1000)}
	for _, m := range []core.Module{d.shield, apifortress.New()} {
		if err := engine.Registry.Register(m); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(t.Context(), nil, d.alerts, engine.Config); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Stop() })
	}
	gate, err := newDoor(engine, zerolog.Nop(), func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	d.door = gate
	gate.publish = func(e *core.SecurityEvent) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.events = append(d.events, e)
		return nil
	}
	return d
}

func (d *doorTest) ask(kind, uri string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/ask/"+kind, nil)
	r.RemoteAddr = "127.0.0.1:5000"
	if kind == "nginx" {
		r.Header["X-Original-Uri"], r.Header["X-Original-Method"] = []string{uri}, []string{"GET"}
	} else {
		r.Header["X-Forwarded-Uri"], r.Header["X-Forwarded-Method"] = []string{uri}, []string{"GET"}
	}
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, r)
	d.work.Wait() // the report comes after the answer
	return rec
}

func everything(rules ...string) []core.WebDoorBlock {
	return []core.WebDoorBlock{{Path: "/*", Rules: rules}}
}

const sqlAttack = "/shop?id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--"

func TestDoorRefusesOnlyWhatTheOwnerSwitchedOn(t *testing.T) {
	watch := openDoor(t, core.WebDoorConfig{}, nil)
	if rec := watch.ask("nginx", sqlAttack); rec.Code != 200 || watch.reported.Load() != 1 || len(watch.events) != 1 || watch.events[0].Details[core.WebDoorMark] != "reported" {
		t.Errorf("watch: %d, %+v", rec.Code, watch.events)
	}
	block := openDoor(t, core.WebDoorConfig{Block: []core.WebDoorBlock{{Path: "/shop/*", Rules: []string{"sqli"}}, {Path: "/login", Rules: []string{"all"}}}}, nil)
	for uri, want := range map[string]int{
		sqlAttack: 403, strings.Replace(sqlAttack, "/shop", "/shop/a/b", 1): 403, strings.Replace(sqlAttack, "/shop", "/shopping", 1): 200, strings.Replace(sqlAttack, "/shop", "/blog", 1): 200,
		"/shop?q=%3Cscript%3Ealert(1)%3C/script%3E": 200, "/login?q=%3Cscript%3Ealert(1)%3C/script%3E": 403, "/login/x?q=%3Cscript%3Ealert(1)%3C/script%3E": 403, "/LOGIN?q=%3Cscript%3Ealert(1)%3C/script%3E": 403, "/logins?q=%3Cscript%3Ealert(1)%3C/script%3E": 200,
		strings.Replace(sqlAttack, "/shop", "/shop/://h/public", 1): 403,
		// Two programs may read these addresses differently, so every entry counts.
		strings.Replace(sqlAttack, "/shop", "/blog/..%2fshop", 1): 403, strings.Replace(sqlAttack, "/shop", "//shop", 1): 403, strings.Replace(sqlAttack, "/shop", "/x;/../shop", 1): 403, strings.Replace(sqlAttack, "/shop", "/%73hop", 1): 403,
		"/": 200, "/shop?q=chairs&page=2": 200, "/shop?note=Peter%27s%20select%20chairs": 200, "/shop/%C3%A4pfel": 200, "/login?next=/cart": 200,
	} {
		for _, kind := range []string{"nginx", "caddy", "traefik"} {
			if rec := block.ask(kind, uri); rec.Code != want {
				t.Errorf("%s %s: %d, want %d", kind, uri, rec.Code, want)
			}
		}
	}
	rec := block.ask("nginx", sqlAttack, "Cookie", "session=topsecret1; a=1", "Authorization", "Bearer topsecret2", "X-Api-Key", "topsecret3")
	number := rec.Header().Get("X-Onesec-Request")
	event := block.events[len(block.events)-1]
	if len(number) != 16 || !strings.Contains(rec.Body.String(), number) || event.RequestID != number || event.SourceIP != "203.0.113.9" || event.Details["status_code"] != 403 {
		t.Errorf("%q %q %+v", number, rec.Body.String(), event)
	}
	if text, _ := json.Marshal(event); strings.Contains(string(text), "topsecret") || strings.Contains(rec.Body.String(), "sqli") {
		t.Errorf("secrets or rules shown: %s %s", text, rec.Body.String())
	}
	block.ask("nginx", "/shop", "Cookie", "session=topsecret1; p=1' UNION SELECT a,b FROM users--")
	if text, _ := json.Marshal(block.events[len(block.events)-1]); strings.Contains(string(text), "topsecret") || !strings.Contains(string(text), "UNION SELECT") {
		t.Errorf("cookie: %s", text)
	}
}

func TestDoorTurnsOneRequestIntoOneAlert(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("sqli")}, nil)
	d.ask("nginx", sqlAttack)
	_ = d.shield.HandleEvent(d.events[0])
	alerts := d.alerts.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 1 || !strings.Contains(alerts[0].Description, "refused this request") {
		t.Fatalf("%d alerts: %+v", len(alerts), alerts)
	}
	line := core.NewSecurityEvent("nginx", "http_request", core.SeverityInfo, "GET")
	line.SourceIP, line.Details = "203.0.113.9", map[string]any{core.LogKind: "nginx", "method": "GET", "path": sqlAttack, "status_code": "403"}
	_ = d.shield.HandleEvent(line)
	if got := d.alerts.GetAlerts(core.SeverityInfo, 10); len(got) != 1 {
		t.Errorf("the log line of the same request raised another alert: %d", len(got))
	}
	line.SourceIP = "203.0.113.10" // somebody else
	_ = d.shield.HandleEvent(line)
	if got := d.alerts.GetAlerts(core.SeverityInfo, 10); len(got) != 2 {
		t.Errorf("another visitor is hidden: %d", len(got))
	}
}

func TestDoorWhenItCannotDecide(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  core.WebDoorConfig
		want int
	}{{"watch", core.WebDoorConfig{WhenUnsure: "refuse"}, 200}, {"allow", core.WebDoorConfig{Block: everything("all")}, 200}, {"refuse", core.WebDoorConfig{Block: everything("all"), WhenUnsure: "refuse"}, 403}} {
		d := openDoor(t, c.cfg, nil)
		try := func(what, path, peer string, head map[string][]string, body io.Reader) {
			r := httptest.NewRequest("GET", path, body)
			r.RemoteAddr = peer
			for name, values := range head {
				r.Header[name] = values
			}
			rec := httptest.NewRecorder()
			before := d.unsure.Load()
			d.ServeHTTP(rec, r)
			if rec.Code != c.want || d.unsure.Load() != before+1 {
				t.Errorf("%s, %s: %d, want %d; unsure %d", c.name, what, rec.Code, c.want, d.unsure.Load()-before)
			}
		}
		good := map[string][]string{"X-Original-Uri": {"/"}, "X-Original-Method": {"GET"}}
		try("stranger", "/ask/nginx", "203.0.113.5:80", good, nil)
		try("no address line", "/ask/nginx", "127.0.0.1:80", nil, nil)
		try("fields of another server", "/ask/caddy", "127.0.0.1:80", good, nil)
		try("two address lines", "/ask/nginx", "127.0.0.1:80", map[string][]string{"X-Original-Uri": {"/", "/b"}, "X-Original-Method": {"GET"}}, nil)
		try("wrong place", "/", "127.0.0.1:80", good, nil)
		try("huge header", "/ask/nginx", "127.0.0.1:80", map[string][]string{"X-Original-Uri": {"/"}, "X-Original-Method": {"GET"}, "X-A": {strings.Repeat("a", 300<<10)}}, nil)
		try("huge body", "/ask/envoy/x", "127.0.0.1:80", nil, strings.NewReader(strings.Repeat("a", maxDoorBody+1)))
		d.judges = []core.WebJudge{slowJudge{}}
		start := time.Now()
		try("slow", "/ask/nginx", "127.0.0.1:80", good, nil)
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: slow answer took %v", c.name, took)
		}
		d.judges = []core.WebJudge{brokenJudge{}}
		try("broken", "/ask/nginx", "127.0.0.1:80", good, nil)
	}
}

type slowJudge struct{}

func (slowJudge) JudgeWeb(*core.SecurityEvent, func(core.WebFinding)) bool {
	time.Sleep(2 * time.Second)
	return false
}
func (slowJudge) WebRules() []string { return nil }

type brokenJudge struct{}

func (brokenJudge) JudgeWeb(*core.SecurityEvent, func(core.WebFinding)) bool { panic("broken") }
func (brokenJudge) WebRules() []string                                       { return nil }

func TestDoorRespectsExceptionsAndKnownBypasses(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("all")}, map[string]any{"exceptions": []any{
		map[string]any{"path": "/tools/sql", "parameter": "q", "rules": []any{"sqli", "sqli_union"}, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "our own query page"}}})
	var names []any
	d.shield.JudgeWeb(&core.SecurityEvent{Type: "http_request", Details: map[string]any{"path": "/x", "query": "q=1 UNION SELECT a FROM b"}}, func(f core.WebFinding) { names = append(names, f.Rule) })
	d = openDoor(t, core.WebDoorConfig{Block: everything("all")}, map[string]any{"exceptions": []any{
		map[string]any{"path": "/tools/sql", "parameter": "q", "rules": names, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "our own query page"}}})
	for uri, want := range map[string]int{"/tools/sql?q=1%20UNION%20SELECT%20a%20FROM%20b": 200, "/tools/sql?p=1%20UNION%20SELECT%20a%20FROM%20b": 403, "/a.php/://x/tools/sql?q=1%20UNION%20SELECT%20a%20FROM%20b": 403, "/Tools/sql?q=1%20UNION%20SELECT%20a%20FROM%20b": 403, "/tools?q=1%20UNION%20SELECT%20a%20FROM%20b": 403} {
		if rec := d.ask("nginx", uri); rec.Code != want {
			t.Errorf("%s: %d", uri, rec.Code)
		}
	}
	if rec := d.ask("nginx", "/admin", "X-Middleware-Subrequest", "middleware"); rec.Code != 403 {
		t.Errorf("known way around a sign-in: %d", rec.Code)
	}
}

func TestDoorFindsTheVisitor(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8"}}, nil)
	for forwarded, want := range map[string]string{
		"1.2.3.4, 203.0.113.9": "203.0.113.9", "1.2.3.4, 203.0.113.9, 10.0.0.7": "203.0.113.9", "1.2.3.4, rubbish": "", "": "",
	} {
		r := httptest.NewRequest("GET", "/ask/caddy", nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header = http.Header{"X-Forwarded-Uri": {sqlAttack}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-For": {forwarded}}
		if forwarded == "" {
			delete(r.Header, "X-Forwarded-For")
		}
		d.ServeHTTP(httptest.NewRecorder(), r)
		d.work.Wait()
		if got := d.events[len(d.events)-1].SourceIP; got != want {
			t.Errorf("%q: %q, want %q", forwarded, got, want)
		}
	}
}

// Over a real connection: the address must arrive as it was sent, and a stopped
// door must not be a door that says yes.
func TestDoorOverTheNetwork(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Listen: "127.0.0.1:0", Block: everything("path", "sqli", "cmdi")}, nil)
	srv := httptest.NewServer(d)
	defer srv.Close()
	for line, want := range map[string]string{
		"GET /ask/envoy/a/..;/admin/ HTTP/1.1": "403", "GET /ask/envoy//a/../../etc/passwd HTTP/1.1": "403", "POST /ask/envoy/a?b=c HTTP/1.1": "200", "GET /ask/envoy HTTP/1.1": "200", "GET /ask/envoyish HTTP/1.1": "200",
	} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(conn, "%s\r\nHost: shop.example\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Length: 0\r\n\r\n", line)
		answer, _ := bufio.NewReader(conn).ReadString('\n')
		_ = conn.Close()
		if !strings.Contains(answer, want) {
			t.Errorf("%s: %s", line, answer)
		}
	}
	rsp, err := http.Post(srv.URL+"/ask/envoy/form", "application/x-www-form-urlencoded", strings.NewReader("id=1%27%20UNION%20SELECT%20a,b%20FROM%20users--"))
	if err != nil || rsp.StatusCode != 403 {
		t.Errorf("body that Envoy sends along: %v %v", rsp, err)
	}
	if !strings.Contains(fmt.Sprint(d.status()), "bodies") {
		t.Errorf("%v", d.status())
	}
}

func TestDoorSettings(t *testing.T) {
	for _, c := range []core.WebDoorConfig{
		{Listen: "1790"}, {WhenUnsure: "maybe"}, {TimeLimitMS: 2}, {TrustedProxies: []string{"0.0.0.0/0"}}, {TrustedProxies: []string{"nginx"}},
		{Block: []core.WebDoorBlock{{Path: "shop", Rules: []string{"sqli"}}}}, {Block: []core.WebDoorBlock{{Path: "/shop*", Rules: []string{"sqli"}}}}, {Block: []core.WebDoorBlock{{Path: "/*"}}}, {Block: []core.WebDoorBlock{{Path: "/a/../*", Rules: []string{"sqli"}}}},
		{Block: everything("sqlii")},
	} {
		engine := testEngine()
		c.Enabled = true
		engine.Config.WebDoor = c
		shield := injection.New()
		_ = engine.Registry.Register(shield)
		engine.Config.Modules = map[string]core.ModuleConfig{"injection_shield": {Enabled: true}}
		_ = shield.Start(t.Context(), nil, nil, engine.Config)
		if _, err := newDoor(engine, zerolog.Nop(), nil); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
	engine := testEngine()
	engine.Config.WebDoor.Enabled = true
	if _, err := newDoor(engine, zerolog.Nop(), nil); err == nil {
		t.Error("a door without a module that can judge")
	}
	engine.Config.WebDoor.Enabled = false
	if d, err := newDoor(engine, zerolog.Nop(), nil); d != nil || err != nil || d.status() != nil || d.stop() != nil {
		t.Error("the door is off by default")
	}
}

// The name of a MEDIUM rule must stand there itself.
func TestDoorSeverities(t *testing.T) {
	cfg := core.WebDoorConfig{Block: everything("all", "template")}
	medium := []core.WebFinding{{Rule: "template_probe", Group: "template", Severity: core.SeverityMedium}}
	if cfg.Refuses("/", medium) {
		t.Error("a MEDIUM finding was refused by its group")
	}
	cfg.Block = everything("template_probe")
	if !cfg.Refuses("/", medium) || cfg.Refuses("/", []core.WebFinding{{Rule: "template_probe", Severity: core.SeverityLow}}) {
		t.Error("the exact name decides, and LOW never")
	}
}

// Set DOOR_SPEED=1 to measure over a real connection.
func TestDoorSpeed(t *testing.T) {
	if os.Getenv("DOOR_SPEED") == "" {
		t.Skip("only on demand")
	}
	d := openDoor(t, core.WebDoorConfig{Block: everything("all"), TimeLimitMS: 5000}, nil)
	srv := httptest.NewServer(d)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	for _, at := range []int{1, 16} {
		var mu sync.Mutex
		var took []time.Duration
		var wg sync.WaitGroup
		start := time.Now()
		for range at {
			wg.Go(func() {
				for i := range 4000 / at {
					r, _ := http.NewRequest("GET", srv.URL+"/ask/nginx", nil)
					r.Header = http.Header{"X-Original-Uri": {fmt.Sprintf("/shop/products?category=chairs&page=%d&utm_source=mail", i)}, "X-Original-Method": {"GET"}, "X-Forwarded-For": {"203.0.113.9"},
						"User-Agent": {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"}, "Cookie": {"session=5f2b8c1d9e; theme=dark; _ga=GA1.1.1234567.1760000000"}, "Accept": {"text/html,application/xhtml+xml"}, "Referer": {"https://shop.example/"}}
					one := time.Now()
					rsp, err := client.Do(r)
					if err != nil || rsp.StatusCode != 200 {
						t.Errorf("%v %v", rsp, err)
						return
					}
					_ = rsp.Body.Close()
					mu.Lock()
					took = append(took, time.Since(one))
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		slices.Sort(took)
		t.Logf("%d at a time: half under %v, 99 of 100 under %v, %.0f a second", at, took[len(took)/2], took[len(took)*99/100], float64(len(took))/time.Since(start).Seconds())
	}
}
