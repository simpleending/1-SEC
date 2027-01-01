// Package mcpserve offers a few tools to an AI assistant over the Model Context
// Protocol on standard input and output. It answers clients of the version
// without a handshake (2026-07-28) and of the older ones that start with
// initialize. See https://modelcontextprotocol.io/specification/2026-07-28.
package mcpserve

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

const (
	current     = "2026-07-28"
	withLists   = "2025-03-26" // the only version where one line can hold several messages
	maxLine     = 1 << 20
	maxList     = 50
	maxAtOnce   = 4
	maxWaiting  = 32
	maxPerMin   = 120
	lastAnswers = 3 * time.Second // for calls that still run when the client closes the input
	unread      = time.Minute     // one answer that the client does not take

	parseError     = -32700
	invalidRequest = -32600
	unknownMethod  = -32601
	invalidParams  = -32602
	wrongVersion   = -32022

	metaVersion = "io.modelcontextprotocol/protocolVersion"
	metaClient  = "io.modelcontextprotocol/clientCapabilities"
	metaServer  = "io.modelcontextprotocol/serverInfo"
)

// The newest one first: it is the answer to a client that asks for another.
var handshakeVersions = []string{"2025-11-25", "2025-06-18", withLists, "2024-11-05"}

// Tool is something that an assistant can call. All tools only read.
type Tool struct {
	Name, Title, Description string
	Input                    json.RawMessage // JSON Schema of the arguments
	// Call returns the text of the answer. An error is shown to the assistant.
	Call func(ctx context.Context, arguments json.RawMessage) (string, error)
}

// Server answers one client.
type Server struct {
	Name, Version, Instructions string
	Tools                       []Tool
	CallTime                    time.Duration // the longest time for one call

	unread time.Duration // for tests
}

var errUnread = errors.New("the client does not read the answers")

type object = map[string]any

type request struct {
	ID     json.RawMessage `json:"id"`
	Method *string         `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

type session struct {
	*Server
	ctx     context.Context
	version string // agreed in the handshake, or empty
	slots   chan struct{}

	out     sync.Mutex
	to      io.Writer
	failed  error
	stuck   chan error // gets one error when a write hangs
	calls   sync.WaitGroup
	mu      sync.Mutex
	running map[string]*call // by the ID as it was written
	started []time.Time
}

type call struct {
	stop      context.CancelFunc
	cancelled bool
}

// Run answers until the client closes the input, or takes no answer for a
// minute. A hanging write cannot be stopped, so the program must end then.
func (s *Server) Run(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	c := &session{Server: s, ctx: ctx, to: out, slots: make(chan struct{}, maxAtOnce), running: map[string]*call{}, stuck: make(chan error, 1)}
	done := make(chan error, 1)
	go func() { done <- c.serve(bufio.NewReaderSize(in, 64<<10), stop) }()
	select {
	case err := <-done:
		return err
	case err := <-c.stuck:
		return err
	}
}

func (c *session) serve(r *bufio.Reader, stop context.CancelFunc) error {
	for {
		line, tooLong, err := readLine(r)
		if tooLong {
			c.write(answer(nil, nil, &rpcError{Code: invalidRequest, Message: fmt.Sprintf("a message can have at most %d KB", maxLine>>10)}))
		} else if len(line) > 0 {
			c.take(line)
		}
		if err == nil {
			err = c.problem()
		}
		if err != nil {
			end := time.AfterFunc(lastAnswers, stop)
			c.calls.Wait()
			end.Stop()
			if errors.Is(err, io.EOF) {
				err = c.problem()
			}
			return err
		}
	}
}

// readLine drops a line that is too long and keeps the place after it.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if tooLong = tooLong || len(line)+len(part) > maxLine; tooLong {
			line = nil
		} else {
			line = append(line, part...)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return bytes.TrimSpace(line), tooLong, err
		}
	}
}

func (c *session) problem() error {
	c.out.Lock()
	defer c.out.Unlock()
	return c.failed
}

func (c *session) write(message any) {
	var b bytes.Buffer
	e := json.NewEncoder(&b) // ends with a line break and has no other
	e.SetEscapeHTML(false)
	err := e.Encode(message)
	c.out.Lock()
	defer c.out.Unlock()
	if err == nil && c.failed == nil {
		late := time.AfterFunc(cmp.Or(c.unread, unread), func() {
			select {
			case c.stuck <- errUnread:
			default:
			}
		})
		_, err = c.to.Write(b.Bytes())
		late.Stop()
	}
	if c.failed == nil {
		c.failed = err
	}
}

func answer(id json.RawMessage, result object, problem *rpcError) object {
	out := object{"jsonrpc": "2.0"}
	if id != nil {
		out["id"] = id
	}
	if problem != nil {
		out["error"] = problem
	} else {
		out["result"] = result
	}
	return out
}

// take handles one line. Calls go on in the background.
func (c *session) take(line []byte) {
	if line[0] != '[' {
		c.handle(line, func(a object) {
			if a != nil {
				c.write(a)
			}
		})
		return
	}
	var list []json.RawMessage
	if err := json.Unmarshal(line, &list); err != nil {
		c.write(answer(nil, nil, &rpcError{Code: parseError, Message: "this is not JSON"}))
		return
	}
	if c.version != withLists || len(list) == 0 || len(list) > maxList {
		c.write(answer(nil, nil, &rpcError{Code: invalidRequest, Message: "send one message on each line"}))
		return
	}
	var mu sync.Mutex
	answers, left := []object{}, len(list)
	for _, one := range list {
		c.handle(one, func(a object) {
			mu.Lock()
			defer mu.Unlock()
			if a != nil {
				answers = append(answers, a)
			}
			if left--; left == 0 && len(answers) > 0 {
				c.write(answers)
			}
		})
	}
}

// handle calls reply once: with the answer, or with nil when there is none.
func (c *session) handle(data []byte, reply func(object)) {
	var r request
	if err := json.Unmarshal(data, &r); err != nil {
		problem := &rpcError{Code: invalidRequest, Message: "this is no request"}
		if !json.Valid(data) {
			problem = &rpcError{Code: parseError, Message: "this is not JSON"}
		}
		reply(answer(nil, nil, problem))
		return
	}
	if r.Method == nil { // an answer, but this server never asks
		reply(nil)
		return
	}
	if r.ID == nil {
		if *r.Method == "notifications/cancelled" {
			c.cancel(r.Params)
		}
		reply(nil)
		return
	}
	if first := r.ID[0]; first != '"' && first != '-' && (first < '0' || first > '9') {
		reply(answer(nil, nil, &rpcError{Code: invalidRequest, Message: "the id must be a text or a number"}))
		return
	}
	modern, problem := c.era(*r.Method, r.Params)
	if problem != nil {
		reply(answer(r.ID, nil, problem))
		return
	}
	finish := func(result object, problem *rpcError) {
		if modern && result != nil {
			result["resultType"] = "complete"
			result["_meta"] = object{metaServer: c.identity()}
		}
		reply(answer(r.ID, result, problem))
	}
	switch method := *r.Method; {
	case method == "initialize" && !modern:
		finish(c.initialize(r.Params))
	case method == "ping" && !modern:
		finish(object{}, nil)
	case method == "server/discover" && modern:
		finish(object{"supportedVersions": versions(), "capabilities": capabilities(), "instructions": c.Instructions, "ttlMs": 300_000, "cacheScope": "public"}, nil)
	case method == "tools/list":
		finish(c.list(r.Params, modern))
	case method == "tools/call":
		c.call(r.ID, r.Params, finish, func() { reply(nil) })
	default:
		finish(nil, &rpcError{Code: unknownMethod, Message: "this server does not know the method"})
	}
}

// era tells a request that carries its version from one after a handshake.
func (c *session) era(method string, params json.RawMessage) (modern bool, problem *rpcError) {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) != nil {
		return false, &rpcError{Code: invalidParams, Message: "params must be an object"}
	}
	raw, carried := p.Meta[metaVersion]
	if !carried {
		if c.version == "" && method != "initialize" && method != "ping" {
			return false, &rpcError{Code: invalidParams, Message: "name the protocol version in _meta, or send initialize first"}
		}
		return false, nil
	}
	var version string
	if json.Unmarshal(raw, &version) != nil {
		return false, &rpcError{Code: invalidParams, Message: "the protocol version must be a text"}
	}
	if slices.Contains(handshakeVersions, version) {
		return false, nil
	}
	if version != current {
		return false, &rpcError{Code: wrongVersion, Message: "Unsupported protocol version", Data: object{"supported": versions(), "requested": version[:min(len(version), 40)]}}
	}
	var client map[string]json.RawMessage
	if json.Unmarshal(p.Meta[metaClient], &client) != nil || client == nil {
		return false, &rpcError{Code: invalidParams, Message: "_meta needs " + metaClient}
	}
	return true, nil
}

func versions() []string { return append([]string{current}, handshakeVersions...) }

func capabilities() object { return object{"tools": object{}} }

func (c *session) identity() object { return object{"name": c.Name, "version": c.Version} }

func (c *session) initialize(params json.RawMessage) (object, *rpcError) {
	var p struct {
		Version string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) != nil || p.Version == "" {
		return nil, &rpcError{Code: invalidParams, Message: "initialize needs protocolVersion"}
	}
	c.version = handshakeVersions[0]
	if slices.Contains(handshakeVersions, p.Version) {
		c.version = p.Version
	}
	return object{"protocolVersion": c.version, "capabilities": capabilities(), "serverInfo": c.identity(), "instructions": c.Instructions}, nil
}

func (c *session) list(params json.RawMessage, modern bool) (object, *rpcError) {
	var p struct {
		Cursor *string `json:"cursor"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) != nil || p.Cursor != nil {
		return nil, &rpcError{Code: invalidParams, Message: "the list of tools has one page"}
	}
	tools := make([]object, 0, len(c.Tools))
	for _, t := range c.Tools {
		tools = append(tools, object{"name": t.Name, "title": t.Title, "description": t.Description, "inputSchema": t.Input,
			"annotations": object{"title": t.Title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}})
	}
	out := object{"tools": tools}
	if modern {
		out["ttlMs"], out["cacheScope"] = 300_000, "public"
	}
	return out, nil
}

// call starts a tool. none is called in place of finish when the client has
// cancelled the call and expects no answer.
func (c *session) call(id, params json.RawMessage, finish func(object, *rpcError), none func()) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil || p.Name == "" {
		finish(nil, &rpcError{Code: invalidParams, Message: "tools/call needs the name of a tool"})
		return
	}
	at := slices.IndexFunc(c.Tools, func(t Tool) bool { return t.Name == p.Name })
	if at < 0 {
		finish(nil, &rpcError{Code: invalidParams, Message: "Unknown tool: " + p.Name[:min(len(p.Name), 100)]})
		return
	}
	if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
		p.Arguments = json.RawMessage("{}")
	}
	if p.Arguments[0] != '{' {
		finish(nil, &rpcError{Code: invalidParams, Message: "arguments must be an object"})
		return
	}
	ctx, stop := context.WithCancel(c.ctx)
	this, problem := c.admit(string(id), stop)
	if problem != nil {
		stop()
		if errors.Is(problem, errTwice) {
			finish(nil, &rpcError{Code: invalidRequest, Message: problem.Error()})
		} else {
			finish(toolAnswer(problem.Error(), true), nil)
		}
		return
	}
	c.calls.Add(1)
	go func() {
		defer c.calls.Done()
		defer stop()
		text, err := c.work(ctx, c.Tools[at], p.Arguments)
		c.mu.Lock()
		delete(c.running, string(id))
		cancelled := this.cancelled
		c.mu.Unlock()
		switch {
		case cancelled:
			none()
		case err != nil:
			finish(toolAnswer(err.Error(), true), nil)
		default:
			finish(toolAnswer(text, false), nil)
		}
	}()
}

func toolAnswer(text string, failed bool) object {
	return object{"content": []object{{"type": "text", "text": text}}, "isError": failed}
}

var errTwice = errors.New("a request with this id is still running")

func (c *session) admit(id string, stop context.CancelFunc) (*call, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[id] != nil {
		return nil, errTwice
	}
	now := time.Now()
	c.started = slices.DeleteFunc(c.started, func(t time.Time) bool { return now.Sub(t) > time.Minute })
	if len(c.running) >= maxAtOnce+maxWaiting || len(c.started) >= maxPerMin {
		return nil, fmt.Errorf("too many calls: at most %d in a minute and %d at once; wait and try again", maxPerMin, maxAtOnce+maxWaiting)
	}
	c.started = append(c.started, now)
	this := &call{stop: stop}
	c.running[id] = this
	return this, nil
}

// work waits for a free place, which does not count as time of the call.
func (c *session) work(ctx context.Context, tool Tool, arguments json.RawMessage) (string, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	ctx, stop := context.WithTimeout(ctx, c.CallTime)
	defer stop()
	text, err := tool.Call(ctx, arguments)
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("no answer within %s; ask for less, or for a shorter time", c.CallTime)
	}
	return text, err
}

// cancel ignores what it does not know, as the protocol asks.
func (c *session) cancel(params json.RawMessage) {
	var p struct {
		ID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if this := c.running[string(p.ID)]; this != nil {
		this.cancelled = true
		this.stop()
	}
}
