package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/1sec-project/1sec/internal/core"
)

// scriptJudge does what a test wants.
type scriptJudge func(path string, found func(core.WebFinding))

func (j scriptJudge) JudgeWeb(event *core.SecurityEvent, found func(core.WebFinding)) bool {
	j(core.DetailText(event, "path"), found)
	return false
}
func (scriptJudge) WebRules() []string { return nil }

var oneFinding = core.WebFinding{Rule: "sqli_union", Group: "sqli", Severity: core.SeverityCritical, Field: "query"}

// send asks without waiting for the report.
func (d *doorTest) send(visitor, path string, headers ...string) int {
	r := httptest.NewRequest("GET", "/ask/nginx", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header = http.Header{"X-Original-Uri": {path}, "X-Original-Method": {"GET"}, "X-Forwarded-For": {visitor}}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, r)
	return rec.Code
}

func TestDoorUsesAndReportsWhatASlowCheckFinds(t *testing.T) {
	second := core.WebFinding{Rule: "xss_img_tag", Group: "xss", Severity: core.SeverityHigh, Field: "body"}
	for name, c := range map[string]struct {
		block []core.WebDoorBlock
		first bool
		want  int
		mark  string
	}{"found in time": {everything("sqli"), true, 403, "refused"}, "found too late": {everything("sqli"), false, 200, "late"}, "watch, in time": {nil, true, 200, "reported"}, "watch, too late": {nil, false, 200, "late"}} {
		d := openDoor(t, core.WebDoorConfig{Block: c.block, TimeLimitMS: 20}, nil)
		more := make(chan struct{})
		d.judges = []core.WebJudge{scriptJudge(func(_ string, found func(core.WebFinding)) {
			if c.first {
				found(oneFinding)
			}
			<-more
			found(oneFinding)
			found(second)
		})}
		code := d.send("203.0.113.9", "/a")
		if len(d.events) != 0 {
			t.Errorf("%s: reported before the end", name)
		}
		close(more)
		d.work.Wait()
		if code != c.want || len(d.events) != 1 || d.events[0].Details[core.WebDoorMark] != c.mark || len(core.DoorFindings(d.events[0])) != 2 || d.late.Load() != map[bool]int64{true: 1}[c.mark == "late"] {
			t.Errorf("%s: %d, %+v", name, code, d.events)
		}
	}
}

func TestOneVisitorDoesNotUseUpTheDoor(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("sqli"), TimeLimitMS: 5000}, nil)
	more := make(chan struct{})
	d.judges = []core.WebJudge{scriptJudge(func(path string, found func(core.WebFinding)) {
		if path == "/slow" {
			<-more
			return
		}
		found(oneFinding)
	})}
	done := make(chan int, 300)
	for range 300 {
		go func() { done <- d.send("203.0.113.9", "/slow") }()
	}
	for start := time.Now(); d.unchecked.Load() < 300-256 && time.Since(start) < 10*time.Second; {
		time.Sleep(5 * time.Millisecond)
	}
	if n := d.unchecked.Load(); n != 300-256 {
		t.Errorf("%d requests of a flood were not checked", n)
	}
	start := time.Now()
	if code := d.send("203.0.113.10", "/a"); code != 403 || time.Since(start) > 2*time.Second {
		t.Errorf("somebody else: %d after %v", code, time.Since(start))
	}
	close(more)
	for range 300 {
		<-done
	}
	d.work.Wait()
	if len(d.short.of) != 0 || d.short.bytes != 0 || d.short.count != 0 {
		t.Errorf("%+v", d.short)
	}
}

// While large requests of the same visitor are still searched, the address line
// of the next one is already checked.
func TestPaddingDoesNotHideTheAddressLine(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("sqli"), TimeLimitMS: 2000}, nil)
	more, started := make(chan struct{}), make(chan struct{})
	for range d.long.each {
		go d.long.do("203.0.113.9", 1, func() { started <- struct{}{}; <-more })
		<-started
	}
	if code := d.send("203.0.113.9", sqlAttack, "X-Note", strings.Repeat("../a", 10<<10)); code != 403 {
		t.Errorf("%d", code)
	}
	close(more)
	d.work.Wait()
	if len(d.events) != 1 || d.events[0].Details[core.WebDoorMark] != "refused" {
		t.Errorf("%+v", d.events)
	}
}

func TestUnsureClosesOnlyTheGuardedPages(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: []core.WebDoorBlock{{Path: "/admin/*", Rules: []string{"all"}}}, WhenUnsure: "refuse", TimeLimitMS: 5000}, nil)
	post := func(path, media, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/ask/envoy"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header = http.Header{"Content-Type": {media}, "X-Forwarded-For": {"203.0.113.9"}, "Cookie": {"s=topsecret"}}
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, r)
		d.work.Wait()
		return rec
	}
	large := strings.Repeat("a ", maxDoorBody)
	photo := "--x\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x01\r\n--x--\r\n"
	for _, c := range []struct {
		path, media, body string
		want              int
	}{
		{"/upload", "text/plain", large, 200}, {"/form", "application/x-www-form-urlencoded", "name=M%FCller", 200}, {"/upload", "multipart/form-data; boundary=x", photo, 200}, {"/admin/photo", "multipart/form-data; boundary=x", photo, 200}, {"/admin/a", "application/json", `{"a":1}`, 200},
		{"/admin/a", "text/plain", large, 403}, {"/Admin/a", "text/plain", large, 403}, {"/a/..%2fadmin", "text/plain", large, 403},
	} {
		d.events = nil
		rec := post(c.path, c.media, c.body)
		if rec.Code != c.want {
			t.Errorf("%s %s: %d", c.path, c.media, rec.Code)
		}
		if c.want == 200 {
			if len(d.events) != 0 {
				t.Errorf("%s: %+v", c.path, d.events[0])
			}
			continue
		}
		number := rec.Header().Get("X-Onesec-Request")
		if len(d.events) != 1 || d.events[0].Type != "web_door_unsure" || d.events[0].RequestID != number || d.events[0].SourceIP != "203.0.113.9" || d.events[0].Details["path"] != c.path || d.events[0].Details["web_door_unsure"] == nil {
			t.Fatalf("%s: %+v", c.path, d.events)
		}
		if text, _ := json.Marshal(d.events[0]); strings.Contains(string(text), "topsecret") || len(text) > 2000 {
			t.Errorf("%s", text)
		}
	}
	d.events = nil
	r := httptest.NewRequest("GET", "/ask/envoy/x", nil)
	r.RemoteAddr = "203.0.113.5:80"
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, r)
	d.work.Wait()
	if rec.Code != 403 || len(d.events) != 1 || d.events[0].RequestID != rec.Header().Get("X-Onesec-Request") {
		t.Errorf("a stranger: %d %+v", rec.Code, d.events)
	}
}

// nginx asks again when it passes a request on inside itself.
func TestOneRequestAskedTwiceIsReportedOnce(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000}, nil)
	for _, agent := range []string{"a", "a", "b"} {
		d.ask("nginx", sqlAttack, "User-Agent", agent)
	}
	if len(d.events) != 2 || d.reported.Load() != 2 {
		t.Errorf("%d events, %d reported", len(d.events), d.reported.Load())
	}
}

func TestDryRunKeepsTheDoorOpen(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("sqli"), WhenUnsure: "refuse"}, nil)
	enforcement := &core.EnforcementConfig{DryRun: true}
	d.dryRun = enforcement.GetDryRun
	if code := d.ask("nginx", sqlAttack).Code; code != 200 || len(d.events) != 1 || d.events[0].Details[core.WebDoorMark] != "reported" || d.heldBack.Load() != 1 {
		t.Errorf("%d %+v", code, d.events)
	}
	if code := d.ask("nginx", "").Code; code != 200 || d.heldBack.Load() != 2 {
		t.Errorf("unsure: %d", code)
	}
	if text := fmt.Sprint(d.status()); !strings.Contains(text, "report only, because enforcement.dry_run is true") {
		t.Error(text)
	}
	enforcement.SetDryRun(false)
	if code := d.ask("nginx", sqlAttack).Code; code != 403 {
		t.Errorf("after dry_run: %d", code)
	}
	engine := testEngine()
	if engine.Config.Enforcement != nil {
		t.Error("without the section the door setting alone counts")
	}
}

func TestSecretsStayOutOfTheReport(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("all"), TimeLimitMS: 5000}, nil)
	attack := "1' UNION SELECT user,password FROM users--"
	for _, heads := range [][]string{
		{"X-Session-Token", "topsecret1", "X-Csrf-Token", "topsecret2", "X-Goog-Api-Key", "topsecret3", "Private-Token", "topsecret4", "Cookie", "s=topsecret5", "Cookie", "t=topsecret6; q=" + attack},
		{"Cookie", "s=topsecret1", "Referer", attack, "Authorization", "Bearer topsecret2", "Authorization", "Basic topsecret3"},
	} {
		d.events = nil
		before := len(d.alerts.GetAlerts(core.SeverityInfo, 1000))
		rec := d.ask("nginx", "/a", heads...)
		if rec.Code != 403 || len(d.events) != 1 {
			t.Fatalf("%v: %d %+v", heads[0], rec.Code, d.events)
		}
		text, _ := json.Marshal(d.events[0])
		if strings.Contains(string(text), "topsecret") {
			t.Errorf("%s", text)
		}
		var stored core.SecurityEvent // as it comes from the bus
		_ = json.Unmarshal(text, &stored)
		_ = d.shield.HandleEvent(&stored)
		alerts := d.alerts.GetAlerts(core.SeverityInfo, 1000)
		if len(alerts) != before+1 {
			t.Errorf("%v: %d new alerts", heads[0], len(alerts)-before)
		}
		if !slices.ContainsFunc(alerts, func(a *core.Alert) bool { return a.Metadata["request_id"] == d.events[0].RequestID }) {
			t.Errorf("%v: no alert carries the number that the visitor saw", heads[0])
		}
	}
}

func TestHugeRequestIsReportedShortened(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000}, nil)
	keep := d.publish
	d.publish = func(e *core.SecurityEvent) error {
		if text, _ := json.Marshal(e); len(text) > 1<<20 {
			return nats.ErrMaxPayload
		}
		return keep(e)
	}
	d.ask("nginx", sqlAttack, "X-A", strings.Repeat("\x01", 300<<10), "Cookie", "s=topsecret")
	if len(d.events) != 1 || d.lost.Load() != 0 || !core.IsCut(d.events[0]) || len(core.DoorFindings(d.events[0])) == 0 {
		t.Fatalf("%d events, %d lost", len(d.events), d.lost.Load())
	}
	if text, _ := json.Marshal(d.events[0]); len(text) > 300<<10 || strings.Contains(string(text), "topsecret") {
		t.Errorf("%d bytes", len(text))
	}
}

func TestAnswerDoesNotWaitForTheEventStore(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{Block: everything("sqli"), TimeLimitMS: 5000}, nil)
	stored, arrived := make(chan struct{}), make(chan struct{}, 9)
	d.publish = func(*core.SecurityEvent) error { arrived <- struct{}{}; <-stored; return nil }
	d.writers = make(chan struct{}, 1)
	if code := d.send("203.0.113.9", sqlAttack); code != 403 {
		t.Errorf("%d", code)
	}
	<-arrived
	if code := d.send("203.0.113.9", sqlAttack); code != 403 {
		t.Errorf("%d", code)
	}
	for start := time.Now(); d.lost.Load() == 0 && time.Since(start) < 5*time.Second; {
		time.Sleep(time.Millisecond)
	}
	close(stored)
	d.work.Wait()
	if d.lost.Load() != 1 {
		t.Errorf("%d reports lost", d.lost.Load())
	}
}

// Envoy sends the address as the visitor wrote it.
func TestDoorReadsALonePercentSign(t *testing.T) {
	got := make(chan string, 1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- r.RequestURI + " " + string(body)
	})}
	go func() { _ = srv.Serve(looseListener{listener}) }()
	defer func() { _ = srv.Close() }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	answers := bufio.NewReader(conn)
	for i, c := range []struct{ uri, extra, want string }{
		{"/ask/envoy/50%-off%", "", "/ask/envoy/50%25-off%25"}, // in one piece
		{"/ask/envoy/sale-50%-off", "", "/ask/envoy/sale-50%25-off"}, {"/ask/envoy/a%2Fb?q=%zz%", "", "/ask/envoy/a%2Fb?q=%25zz%25"}, {"/ask/envoy/%2%41", "", "/ask/envoy/%252%41"}, {"/ask/envoy/a", "", "/ask/envoy/a"},
		{"/ask/envoy/100%", "Expect: 100-continue\r\n", "/ask/envoy/100%25"},
	} {
		text := "POST " + c.uri + " HTTP/1.1\r\nHost: a\r\n" + c.extra + "Content-Length: 6\r\n\r\n"
		for len(text) > 0 { // the others in small pieces, so that a %xx is torn apart
			n := len(text)
			if i > 0 {
				n = min(n, 7)
			}
			if _, err := conn.Write([]byte(text[:n])); err != nil {
				t.Fatal(err)
			}
			text = text[n:]
			time.Sleep(time.Millisecond)
		}
		if c.extra != "" {
			if line, _ := answers.ReadString('\n'); !strings.Contains(line, " 100 ") {
				t.Fatal(line)
			}
			_, _ = answers.ReadString('\n')
		}
		_, _ = conn.Write([]byte("5%-off"))
		rsp, err := http.ReadResponse(answers, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = rsp.Body.Close()
		if rsp.StatusCode != 200 {
			t.Fatalf("%s: %d", c.uri, rsp.StatusCode)
		}
		if last := <-got; last != c.want+" 5%-off" {
			t.Errorf("%s: %s", c.uri, last)
		}
	}
}

// pieces is a connection whose bytes arrive in these pieces.
type pieces struct {
	net.Conn
	left []string
}

func (p *pieces) Write(b []byte) (int, error) { return len(b), nil }
func (p *pieces) Read(b []byte) (int, error) {
	if len(p.left) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.left[0])
	p.left = p.left[1:]
	return n, nil
}

// The server reads one byte alone while it answers.
func TestFirstByteAfterAnAnswerAlone(t *testing.T) {
	for _, c := range []struct {
		left []string
		want string
	}{
		{[]string{"k", " % %-"}, "k % %-"},
		{[]string{"P", "OST", " /as", "k %-"}, "POST /ask %-"},
		{[]string{"P", "OST /ask/envoy/a%", " HTTP/1.1\r\n%-"}, "POST /ask/envoy/a%25 HTTP/1.1\r\n%-"},
		{[]string{"GET", " ", "/", "ask/envoy/50%-off HTTP/1.1\r\n"}, "GET /ask/envoy/50%25-off HTTP/1.1\r\n"},
	} {
		conn := &looseConn{Conn: &pieces{left: c.left}}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n"))
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != c.want {
			t.Errorf("%q: %q %v, want %q", c.left, got, err, c.want)
		}
	}
}

// A request that is sent before the last answer has its body after that answer.
func TestBodyAfterAnAnswerStaysAsItIs(t *testing.T) {
	got := make(chan string, 5)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- r.RequestURI + " " + string(body)
	})}
	go func() { _ = srv.Serve(looseListener{listener}) }()
	defer func() { _ = srv.Close() }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	answers := bufio.NewReader(conn)
	one := func(page, body string) string {
		return fmt.Sprintf("POST /ask/envoy/%s HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%s", page, len(body), body)
	}
	for _, body := range []string{"1%-2%-3%-", "abc/ask % %-", "POST %-%-%-"} {
		second := one("b", body)
		_, _ = conn.Write([]byte(one("a%", "x") + second[:len(second)-6]))
		for i, want := range []string{"/ask/envoy/a%25 x", "/ask/envoy/b " + body, "/ask/envoy/c%25 y"} {
			rsp, err := http.ReadResponse(answers, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = rsp.Body.Close()
			if rsp.StatusCode != 200 {
				t.Fatalf("%q: %d", want, rsp.StatusCode)
			}
			if text := <-got; text != want {
				t.Errorf("%q, want %q", text, want)
			}
			switch i {
			case 0:
				_, _ = conn.Write([]byte(second[len(second)-6:]))
			case 1:
				_, _ = conn.Write([]byte(one("c%", "y")))
			}
		}
	}
}
