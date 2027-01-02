package mcpgate

// A server that is reached over HTTP. The client still starts the gateway as a
// local program, so no port is opened. Every message goes out as a request of
// its own and comes back as one JSON answer or as a stream of events:
// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
// Servers of the versions 2025-03-26 to 2025-11-25 also have a session and a
// stream for their own messages.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxRemoteCalls = 256 // questions that wait for an answer
	maxResumes     = 5   // tries to read on after a cut, without a new message
	connectWait    = 15 * time.Second
	noticeWait     = 30 * time.Second // for a message that gets no answer
	goodbyeWait    = 2 * time.Second
	maxErrorPage   = 64 << 10
)

// answerWait is how long a server may be silent while a question is open.
var answerWait = 10 * time.Minute

const (
	versionField = "io.modelcontextprotocol/protocolVersion"
	askHeader    = "application/json, text/event-stream"
)

var (
	errSessionOver = errors.New("the server has ended the session")
	errRedirect    = errors.New("it points to another address. Use that address, if you trust it")
)

// RemoteAddress checks the address of a server: HTTPS, or HTTP on this computer.
func RemoteAddress(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "":
		return nil, errors.New("the address of the server must look like https://mcp.example.com/mcp")
	case u.User != nil:
		return nil, errors.New("put no name or password in the address; use --token-env")
	case u.Fragment != "":
		return nil, errors.New("the address of the server must not have a part after #")
	case u.Scheme == "https" || u.Scheme == "http" && onThisComputer(u.Hostname()):
		return u, nil
	}
	return nil, errors.New("the address must begin with https://. Only a server on this computer may use http://")
}

func onThisComputer(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}

type remote struct {
	g       *gateway
	address *url.URL
	client  *http.Client
	ctx     context.Context
	failed  chan error
	busy    sync.WaitGroup // questions that end by themselves
	pass    sync.Mutex     // one message of the server at a time

	renewing sync.Mutex

	mu       sync.Mutex
	session  string
	version  string          // agreed in initialize; empty for the newer form without it
	hello    json.RawMessage // the client's initialize, to begin a session again
	open     map[string]*question
	mirrored map[string][]mirror // tool: arguments that are repeated in head lines
}

type question struct {
	id     json.RawMessage
	method string
	modern bool // it names its own protocol version, and there is no session
	cancel context.CancelFunc
	ended  atomic.Bool // the client does not want the answer any more
}

func newRemote(ctx context.Context, g *gateway) (*remote, error) {
	address, err := RemoteAddress(g.URL)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: connectWait}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: dialer.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: connectWait,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: 90 * time.Second,
	}
	if address.Scheme == "http" {
		transport.Proxy = nil
		dialer.Control = func(_, to string, _ syscall.RawConn) error { // localhost is only a name
			if at, err := netip.ParseAddrPort(to); err != nil || !at.Addr().Unmap().IsLoopback() {
				return errors.New("this name is not on this computer")
			}
			return nil
		}
	}
	return &remote{g: g, address: address, ctx: ctx, failed: make(chan error, 1), open: map[string]*question{}, mirrored: map[string][]mirror{},
		client: &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, before []*http.Request) error {
			if next.URL.Scheme != address.Scheme || !strings.EqualFold(next.URL.Host, address.Host) || next.Method != before[0].Method || len(before) > 3 {
				return errRedirect
			}
			return nil
		}}}, nil
}

// runRemote passes messages until the client ends.
func (g *gateway) runRemote(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	r, err := newRemote(ctx, g)
	if err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, stopSignals()...)
	defer signal.Stop(signals)
	defer keepPipe()()
	fromClient := make(chan error, 1)
	go func() { fromClient <- g.clientToServer(ctx, r) }()
	select {
	case err = <-fromClient:
		if err == nil { // the last questions may still get their answers
			waitFor(&r.busy, closeWait)
		}
	case err = <-r.failed: // the client is gone
	case <-signals:
	case <-ctx.Done():
	}
	r.goodbye()
	stop()
	g.finish()
	return err
}

// Write takes what the client sent, after the gateway has read it.
func (r *remote) Write(line []byte) (int, error) {
	parts, _, err := split(bytes.TrimSpace(line))
	if err != nil {
		return 0, err
	}
	for _, part := range parts { // the newer versions take no lists
		r.send(part)
	}
	return len(line), nil
}

func (r *remote) send(raw json.RawMessage) {
	m, _ := parseObject(raw)
	id, method := m["id"], str(m["method"])
	if method == "" || !isID(id) {
		r.notify(raw, m, method)
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	q := &question{id: id, method: method, modern: versionIn(m) != "", cancel: cancel}
	r.mu.Lock()
	full := len(r.open) >= maxRemoteCalls
	if !full {
		r.open[string(id)] = q
	}
	if method == "initialize" {
		r.hello, r.session, r.version = raw, "", ""
	}
	r.mu.Unlock()
	if full {
		cancel()
		r.deliver(encode(failure(id, -32000, "1-SEC did not ask the server, because too many questions are open")))
		return
	}
	lasting := method == "subscriptions/listen"
	if !lasting {
		r.busy.Add(1)
	}
	go func() {
		if !lasting {
			defer r.busy.Done()
		}
		defer cancel()
		defer func() {
			r.mu.Lock()
			if r.open[string(id)] == q {
				delete(r.open, string(id))
			}
			r.mu.Unlock()
		}()
		r.ask(ctx, raw, m, q)
	}()
}

// notify sends a message that gets no answer, and waits until it is taken: the
// next message may depend on it.
func (r *remote) notify(raw json.RawMessage, m object, method string) {
	if method == "notifications/cancelled" {
		params, _ := parseObject(m["params"])
		r.mu.Lock()
		q := r.open[string(params["requestId"])]
		r.mu.Unlock()
		if q != nil {
			q.ended.Store(true)
			defer q.cancel()
			if q.modern {
				return // closing the connection says it
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.ctx, noticeWait)
	defer cancel()
	session := r.sessionNow()
	err := r.deliverNotice(ctx, raw, m)
	if errors.Is(err, errSessionOver) {
		if err = r.renew(ctx, session); err == nil {
			err = r.deliverNotice(ctx, raw, m)
		}
	}
	if err != nil {
		r.say("notice "+method, "the server did not take the message %s: %v", cmp.Or(method, "answer"), err)
	}
	if method == "notifications/initialized" {
		go r.listen()
	}
}

func (r *remote) deliverNotice(ctx context.Context, raw json.RawMessage, m object) error {
	res, err := r.post(ctx, raw, m)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return r.refusal(res, versionIn(m) != "")
}

func (r *remote) say(once, format string, a ...any) {
	r.g.mu.Lock()
	defer r.g.mu.Unlock()
	r.g.say("remote "+once, format, a...)
}

func (r *remote) sessionNow() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.session
}

// ask puts one question and passes on what comes back. The client always gets
// an answer, if only that there is none.
func (r *remote) ask(ctx context.Context, raw json.RawMessage, m object, q *question) {
	session := r.sessionNow()
	answered, err := r.askOnce(ctx, raw, m, q)
	if errors.Is(err, errSessionOver) && q.method != "initialize" {
		if err = r.renew(ctx, session); err == nil {
			answered, err = r.askOnce(ctx, raw, m, q)
		}
	}
	if answered || q.ended.Load() || r.ctx.Err() != nil {
		return
	}
	if err == nil {
		err = errors.New("the connection ended first")
	}
	r.deliver(encode(failure(q.id, -32000, "1-SEC got no answer from the server: "+core.PlainText(err.Error(), 300))))
}

func (r *remote) askOnce(ctx context.Context, raw json.RawMessage, m object, q *question) (answered bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var late atomic.Bool
	alive := func() {}
	if q.method != "subscriptions/listen" {
		timer := time.AfterFunc(answerWait, func() { late.Store(true); cancel() })
		defer timer.Stop()
		alive = func() { timer.Reset(answerWait) }
	}
	defer func() {
		if err != nil && late.Load() {
			err = fmt.Errorf("it was silent for %s", answerWait)
		}
	}()
	res, err := r.post(ctx, raw, m)
	if err != nil {
		return false, err
	}
	defer func() { res.Body.Close() }()
	if err := r.refusal(res, q.modern); err != nil {
		if problem := new(serverError); errors.As(err, &problem) && problem.answer != nil {
			problem.answer["id"] = q.id
			return true, r.deliver(encode(problem.answer))
		}
		return false, err
	}
	if q.method == "initialize" {
		r.mu.Lock()
		r.session = res.Header.Get("Mcp-Session-Id")
		r.mu.Unlock()
	}
	s := stream{r: r, q: q, alive: alive}
	for tries := 0; ; {
		if media(res) != "text/event-stream" {
			if media(res) != "application/json" {
				return false, errors.New("its answer is neither JSON nor a stream of events")
			}
			data, err := core.ReadBoundedResponse(res.Body, maxMessage)
			if err != nil {
				return false, plainError(err)
			}
			return s.receive(data)
		}
		before := s.count
		answered, err = s.read(res.Body)
		if answered || ctx.Err() != nil || errors.Is(err, errTooLong) || errors.Is(err, errUnclear) {
			return answered, err
		}
		// The older versions let a server cut the line and go on later.
		if s.count > before {
			tries = 0
		}
		if tries++; s.last == "" || q.modern || tries > maxResumes {
			return false, err
		}
		if !pause(ctx, s.wait(tries)) {
			return false, ctx.Err()
		}
		_ = res.Body.Close()
		next, err := r.get(ctx, s.last)
		if err != nil {
			return false, err
		}
		res = next
		if err := r.refusal(res, false); err != nil {
			return false, err
		}
	}
}

func pause(ctx context.Context, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func media(res *http.Response) string {
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return kind
}

// versionIn is the protocol version that a message names itself.
func versionIn(m object) string {
	params, _ := parseObject(m["params"])
	meta, _ := parseObject(params["_meta"])
	return str(meta[versionField])
}

func (r *remote) request(ctx context.Context, method string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, r.address.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the address cannot be used")
	}
	for name, values := range r.g.Headers {
		req.Header[name] = values
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session != "" {
		req.Header.Set("Mcp-Session-Id", r.session)
	}
	if r.version != "" {
		req.Header.Set("Mcp-Protocol-Version", r.version)
	}
	return req, nil
}

func (r *remote) do(req *http.Request) (*http.Response, error) {
	res, err := r.client.Do(req)
	if err != nil {
		return nil, plainError(err)
	}
	return res, nil
}

// plainError leaves out the address, which can hold a key.
func plainError(err error) error {
	var at *url.Error
	if errors.As(err, &at) {
		return at.Err
	}
	return err
}

func (r *remote) post(ctx context.Context, raw json.RawMessage, m object) (*http.Response, error) {
	req, err := r.request(ctx, http.MethodPost, raw)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", askHeader)
	method := str(m["method"])
	if method == "initialize" {
		req.Header.Del("Mcp-Session-Id")
		req.Header.Del("Mcp-Protocol-Version")
	}
	if version := versionIn(m); version != "" {
		params, _ := parseObject(m["params"])
		req.Header.Del("Mcp-Session-Id")
		req.Header.Set("Mcp-Protocol-Version", headerValue(version))
		req.Header.Set("Mcp-Method", headerValue(method))
		switch method {
		case "tools/call":
			name := str(params["name"])
			req.Header.Set("Mcp-Name", headerValue(name))
			r.mu.Lock()
			repeat := r.mirrored[name]
			r.mu.Unlock()
			for _, it := range repeat {
				if value, ok := it.value(params["arguments"]); ok {
					req.Header.Set("Mcp-Param-"+it.header, headerValue(value))
				}
			}
		case "prompts/get":
			req.Header.Set("Mcp-Name", headerValue(str(params["name"])))
		case "resources/read":
			req.Header.Set("Mcp-Name", headerValue(str(params["uri"])))
		}
	}
	return r.do(req)
}

func (r *remote) get(ctx context.Context, last string) (*http.Response, error) {
	req, err := r.request(ctx, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	return r.do(req)
}

// serverError is an HTTP status that is no success.
type serverError struct {
	text   string
	answer object // an error in the form of the protocol
}

func (e *serverError) Error() string { return e.text }

func (r *remote) refusal(res *http.Response, modern bool) error {
	code := res.StatusCode
	if code >= 200 && code < 300 {
		return nil
	}
	if code == http.StatusNotFound && !modern && res.Request.Header.Get("Mcp-Session-Id") != "" {
		return errSessionOver
	}
	problem := &serverError{text: fmt.Sprintf("it answered with HTTP status %d", code)}
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		problem.text += ". It wants a key that it accepts: give the name of the variable that holds it with --token-env or --header-env. The gateway cannot sign in with a browser"
		return problem
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		problem.text += ". Check the address. Servers that only have the old form with two addresses (HTTP+SSE) do not work here"
	}
	if media(res) == "application/json" {
		data, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorPage))
		if m, err := parseObject(bytes.TrimSpace(data), "jsonrpc", "id", "method", "result", "error"); err == nil && hasValue(m["error"]) && m["method"] == nil && m["result"] == nil && json.Valid(data) {
			var line bytes.Buffer
			if json.Compact(&line, m["error"]) == nil {
				problem.answer = object{"jsonrpc": json.RawMessage(`"2.0"`), "error": line.Bytes()}
			}
		}
	}
	return problem
}

// renew begins a new session after the server has forgotten the old one, for
// example after its restart. The client does not notice it.
func (r *remote) renew(ctx context.Context, old string) error {
	ctx, cancel := context.WithTimeout(ctx, noticeWait) // others wait for the same lock
	defer cancel()
	r.renewing.Lock()
	defer r.renewing.Unlock()
	r.mu.Lock()
	hello, now := r.hello, r.session
	r.mu.Unlock()
	if now != old {
		return nil // somebody else did it
	}
	if hello == nil {
		return errSessionOver
	}
	m, _ := parseObject(hello)
	res, err := r.post(ctx, hello, m)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := r.refusal(res, false); err != nil {
		return err
	}
	quiet := stream{r: r, q: &question{id: m["id"], method: "initialize"}, alive: func() {}, keep: true}
	answered := false
	if media(res) == "text/event-stream" {
		answered, err = quiet.read(res.Body)
	} else {
		var data []byte
		if data, err = core.ReadBoundedResponse(res.Body, maxMessage); err == nil {
			answered, err = quiet.receive(data)
		}
	}
	if err != nil || !answered {
		return errSessionOver
	}
	r.mu.Lock()
	r.session = res.Header.Get("Mcp-Session-Id")
	r.mu.Unlock()
	ready := json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	m, _ = parseObject(ready)
	if err := r.deliverNotice(ctx, ready, m); err != nil {
		return err
	}
	r.say("renewed", "the server had forgotten the session, and a new one was begun")
	go r.listen()
	return nil
}

// listen reads what an older server says without a question, such as that its
// tools have changed. Many servers have no such stream.
func (r *remote) listen() {
	session := r.sessionNow()
	s := stream{r: r, alive: func() {}}
	for tries := 0; r.ctx.Err() == nil && session == r.sessionNow(); {
		before, began := s.count, time.Now()
		res, err := r.get(r.ctx, s.last)
		if err == nil {
			if res.StatusCode != http.StatusOK || media(res) != "text/event-stream" {
				_ = res.Body.Close()
				return
			}
			_, err = s.read(res.Body)
			_ = res.Body.Close()
		}
		if errors.Is(err, errTooLong) {
			return
		}
		if tries++; s.count > before || time.Since(began) > time.Minute {
			tries = 1
		}
		wait := s.wait(tries)
		if tries > maxResumes {
			wait = time.Minute // it is away for longer, so ask less often
		}
		if !pause(r.ctx, wait) {
			return
		}
	}
}

// goodbye ends the session at the server.
func (r *remote) goodbye() {
	if r.sessionNow() == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), goodbyeWait)
	defer cancel()
	if req, err := r.request(ctx, http.MethodDelete, nil); err == nil {
		if res, err := r.do(req); err == nil {
			_ = res.Body.Close()
		}
	}
}

// deliver gives a message of the server to the gateway, which checks it and
// passes it on.
func (r *remote) deliver(line []byte) error {
	r.pass.Lock()
	defer r.pass.Unlock()
	err := r.g.serverMessage(line)
	if err != nil {
		select {
		case r.failed <- err:
		default:
		}
	}
	return err
}
