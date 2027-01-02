package mcpgate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// website is an MCP server over HTTP. Each test says what it does.
type website struct {
	mu      sync.Mutex
	got     []http.Header
	streams bool   // answer with events
	session string // the one that it knows now
	old     bool   // it wants a session
}

func (s *website) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	head := r.Header.Clone()
	head.Set("Method", r.Method)
	s.got = append(s.got, head)
	session, old := s.session, s.old
	s.mu.Unlock()
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	if old && m.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != session {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if m.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	result := `{"content":[{"type":"text","text":"done"}]}`
	switch m.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", session)
		result = `{"protocolVersion":"2025-11-25"}`
	case "tools/list":
		result = `{"tools":` + two + `}`
	case "tools/call":
		if m.Params.Name == "write" {
			result = `{"content":[{"type":"text","text":"card ` + sampleCard + `"}]}`
		}
	}
	if !s.streams {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprintf(w, "{\n \"jsonrpc\": \"2.0\",\n \"id\": %s,\n \"result\": %s}", m.ID, result)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, ": hello\n\nid: 1\ndata:\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":%s,\"result\":%s}\n\n", m.ID, result)
}

func (s *website) heads() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.got...)
}

func remoteClient(t *testing.T, handler http.Handler, set func(*Options)) *client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return connect(t, "", two, func(o *Options) {
		o.Command, o.URL = nil, server.URL+"/mcp?key=private"
		o.Headers = http.Header{"Authorization": {"Bearer token"}}
		if set != nil {
			set(o)
		}
	})
}

const hello = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`

func TestRemoteServer(t *testing.T) {
	for _, streams := range []bool{false, true} {
		s := &website{session: "abc", old: true, streams: streams}
		c := remoteClient(t, s, nil)
		next := func(line string) string {
			got := c.ask(line)
			if streams && strings.Contains(got, "progress") {
				got = c.read()
			}
			return got
		}
		if got := next(hello); got != `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}` {
			t.Error(got)
		}
		c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		if got := next(`{"jsonrpc":"2.0","id":"l","method":"tools/list"}`); got != `{"jsonrpc":"2.0","id":"l","result":{"tools":`+two+`}}` {
			t.Error(got)
		}
		if got := next(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read","arguments":{}}}`); !strings.Contains(got, `"done"`) {
			t.Error(got)
		}
		before := len(s.heads())
		if got := c.call("other"); !strings.Contains(got, "not one of the approved tools") || len(s.heads()) > before+1 { // the stream of an older server may come late
			t.Error(got)
		}
		if code := c.end(); code != 0 || c.err != nil {
			t.Errorf("exit %d, %v", code, c.err)
		}
		heads := s.heads()
		for i, head := range heads {
			if head.Get("Authorization") != "Bearer token" || i > 0 && (head.Get("Mcp-Session-Id") != "abc" || head.Get("Mcp-Protocol-Version") != "2025-11-25") {
				t.Errorf("request %d: %v", i, head)
			}
		}
		if last := heads[len(heads)-1]; last.Get("Method") != http.MethodDelete {
			t.Errorf("the session was not ended: %v", last)
		}
	}
}

func TestRemoteSessionIsRenewed(t *testing.T) {
	s := &website{session: "first", old: true}
	c := remoteClient(t, s, nil)
	c.ask(hello)
	c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	c.tools()
	s.mu.Lock()
	s.session = "second"
	s.mu.Unlock()
	if got := c.call("read"); !strings.Contains(got, `"done"`) {
		t.Error(got)
	}
	if got := c.ask(`{"jsonrpc":"2.0","id":9,"method":"ping"}`); !strings.Contains(got, `"id":9`) { // nothing of the renewal came in between
		t.Error(got)
	}
}

func TestRemoteHeadLinesOfTheNewerProtocol(t *testing.T) {
	const schema = `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"in":{"type":"object","properties":{"n":{"type":"integer","x-mcp-header":"N"}}}}}`
	const bad = `{"type":"object","properties":{"list":{"type":"array","items":{"type":"string","x-mcp-header":"L"}}}}`
	s := &website{}
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") == "tools/list" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read","inputSchema":%s},{"name":"write","inputSchema":%s}]}}`, schema, bad)
			return
		}
		s.ServeHTTP(w, r)
	})
	c := remoteClient(t, list, nil)
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`
	got := c.ask(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + meta + `}}`)
	if !strings.Contains(got, `"read"`) || strings.Contains(got, `"write"`) {
		t.Error(got)
	}
	c.ask(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read","arguments":{"region":"Köln","in":{"n":42}},` + meta + `}}`)
	head := s.heads()[0]
	for name, want := range map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "read", "Mcp-Param-Region": "=?base64?S8O2bG4=?=", "Mcp-Param-N": "42", "Mcp-Session-Id": ""} {
		if head.Get(name) != want {
			t.Errorf("%s: %q", name, head.Get(name))
		}
	}
}

func TestRemoteProblemsReachTheClient(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the token went to another address: %v", r.Header)
	}))
	defer elsewhere.Close()
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		}, "points to another address"},
		"sign-in": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }, "--token-env"},
		"a page": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<p>hi</p>")
		}, "neither JSON"},
		"cut": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":5")
		}, "connection ended"},
		"no JSON": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, "{")
		}, "not JSON"},
		"its own error": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32022,"message":"another version"}}`)
		}, `"code":-32022`},
		"read twice": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":5,"result":{},"result":{"content":[]}}`)
		}, "no answer"},
	} {
		client := remoteClient(t, c.handler, nil)
		got := client.call("read")
		if !strings.Contains(got, c.want) || !strings.Contains(got, `"id":5`) || !strings.Contains(got, `"error"`) {
			t.Errorf("%s: %s", name, got)
		}
		client.end()
		if seen := got + client.problems.String(); strings.Contains(seen, "private") || strings.Contains(seen, "Bearer") {
			t.Errorf("%s shows a key: %s", name, seen)
		}
	}
}

func TestRemoteServerThatIsAway(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	address := server.URL
	server.Close()
	c := connect(t, "", two, func(o *Options) { o.Command, o.URL = nil, address })
	if got := c.call("read"); !strings.Contains(got, "got no answer") {
		t.Error(got)
	}
}

func TestRemoteStreamIsReadOnAfterACut(t *testing.T) {
	c := remoteClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.Method == http.MethodGet && r.Header.Get("Last-Event-ID") == "e7" {
			fmt.Fprint(w, "id: e8\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[]}}\n\n")
			return
		}
		fmt.Fprint(w, "id: e7\nretry: 100\ndata:\n\n")
	}), nil)
	if got := c.call("read"); got != `{"jsonrpc":"2.0","id":5,"result":{"content":[]}}` {
		t.Error(got)
	}
}

func TestRemoteMessagesOfTheServer(t *testing.T) {
	c := remoteClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":77,\"result\":{\"tools\":[]}}\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}), nil)
	// The answer to a question that nobody asked does not pass.
	if got := c.ask(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); got != `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` {
		t.Error(got)
	}
	if code := c.end(); code != 0 {
		t.Error(code)
	}
}

func TestRemoteCancel(t *testing.T) {
	gone, begun := make(chan bool, 1), make(chan bool, 1)
	c := remoteClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "ping") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":6,"result":{}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		begun <- true
		<-r.Context().Done()
		gone <- true
	}), nil)
	c.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	<-begun
	c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}`)
	select {
	case <-gone:
	case <-time.After(20 * time.Second):
		t.Error("the question stays open")
	}
	if got := c.ask(`{"jsonrpc":"2.0","id":6,"method":"ping"}`); !strings.Contains(got, `"id":6`) {
		t.Error(got)
	}
}

func TestRemoteAnswersAreRead(t *testing.T) {
	c := remoteClient(t, &website{}, func(o *Options) { o.Private = ContentHide })
	c.tools()
	if got := c.call("write"); strings.Contains(got, sampleCard) || !strings.Contains(got, "[hidden:card]") {
		t.Error(got)
	}
}

func TestRemoteAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"https://mcp.example.com/mcp": true, "https://mcp.example.com": true, "http://127.0.0.1:8000/mcp": true, "http://localhost:8000": true, "http://[::1]:8000": true,
		"http://mcp.example.com/mcp": false, "http://127.0.0.1.example.com": false, "http://10.0.0.5/mcp": false, "https://me:word@mcp.example.com": false,
		"ftp://mcp.example.com": false, "mcp.example.com": false, "": false, "https:///mcp": false, "https://mcp.example.com/#a": false,
	} {
		if _, err := RemoteAddress(address); (err == nil) != want {
			t.Errorf("%s: %v", address, err)
		}
	}
	if code, err := Run(context.Background(), Options{Name: "x", URL: "http://mcp.example.com", Folder: t.TempDir(), In: strings.NewReader(""), Out: io.Discard, Problems: io.Discard}); code != 1 || err == nil {
		t.Errorf("%d %v", code, err)
	}
}

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

func remoteWith(t *testing.T, ctx context.Context, answer answers) *remote {
	t.Helper()
	r, err := newRemote(ctx, &gateway{Options: Options{URL: "https://mcp.example.com/mcp", Problems: io.Discard}, told: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	r.client.Transport = answer
	return r
}

func TestRemoteRenewalEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := remoteWith(t, t.Context(), func(r *http.Request) (*http.Response, error) { // takes the connection and never answers
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		r.hello = json.RawMessage(hello)
		if err := r.renew(t.Context(), ""); err == nil {
			t.Error("no error")
		}
	})
}

func TestRemoteListensAgainAfterALongBreak(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		asked := 0
		r := remoteWith(t, ctx, func(*http.Request) (*http.Response, error) { asked++; return nil, io.ErrUnexpectedEOF })
		go r.listen()
		time.Sleep(time.Hour)
		synctest.Wait()
		if asked < 50 || asked > 70 {
			t.Errorf("asked %d times in an hour", asked)
		}
		stop()
		synctest.Wait()
	})
}

func TestReportHidesAKeyInThePath(t *testing.T) {
	for address, want := range map[string]string{
		"https://mcp.example.com/s/Zk3vQ9xTb7LmN2pRw8Yd/mcp?key=private":   "https://mcp.example.com/s/***/mcp",
		"https://mcp.example.com/3f2a91bc-77de-4c1a-9b0e-5d6f7a8b9c0d/mcp": "https://mcp.example.com/***/mcp",
		"https://mcp.example.com/my-company-tools-v2-production/mcp":       "https://mcp.example.com/my-company-tools-v2-production/mcp",
	} {
		g := &gateway{Options: Options{URL: address}}
		if got := g.report(json.RawMessage(`{"name":"read"}`), "read", "", "")["mcp_server_url"]; got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}
