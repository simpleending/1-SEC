// Package mcpgate stands between an MCP client and one MCP server. It
// passes messages on, and decides about tools: which may be seen, which may be
// called, and whether a tool still is what it was when a person approved it.
package mcpgate

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/agentcall"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
	"github.com/1sec-project/1sec/internal/redact"
)

const (
	maxOpenCalls = 10000
	closeWait    = 5 * time.Second // for a server whose input was closed
	stopWait     = 3 * time.Second // after the signal to stop
	drainWait    = 2 * time.Second // for the last output of a server that ended
)

// Options of one gateway.
type Options struct {
	Name     string      // of the server, as in mcp__name__tool
	Agent    string      // name for the role policy and for a pause
	Command  []string    // the server, or:
	URL      string      // its address, see RemoteAddress
	Headers  http.Header // for that address: keys from variables of the environment
	Allow    []string    // tools that may be used; empty: all approved ones
	AllowNew bool        // take new tools without asking
	Watch    bool        // report and record, and refuse nothing except for a paused agent
	Orders   string      // orders to the assistant in an answer: ContentOff, ContentWatch (also "") or ContentRefuse
	Private  string      // keys and personal data in calls and answers: also ContentHide
	Folder   string      // for pins and the call record
	Record   bool

	Client            *agentcall.Client // nil: do not ask the engine
	RefuseUnreachable bool

	In       io.Reader
	Out      io.Writer
	Problems io.Writer // for people; never the protocol
}

type gateway struct {
	Options
	session string
	pins    string
	record  record
	monitor *aicontainment.ToolIntegrityMonitor

	out sync.Mutex // one message at a time to the client

	mu        sync.Mutex
	assistant string            // what the client calls itself
	held      map[string]string // tools held back, and why
	number    int
	open      map[string]openCall // by request ID
	refused   int
	dropped   int
	paused    string // reason of the last answer, kept while the engine is away
	told      map[string]bool
	heldBack  int // answers
	partly    int // calls and answers that were not read to their end

	reported   map[string]bool // finds of this session
	unreported int

	reports sync.WaitGroup

	lines  chan string // for Problems
	said   sync.WaitGroup
	unsaid int  // messages for people that did not fit
	quiet  bool // the last message was sent
}

type openCall struct {
	number int
	tool   string
	start  time.Time
}

// Run starts the server and passes messages until one side ends. It returns
// the exit code of the server.
func Run(ctx context.Context, o Options) (int, error) {
	g := &gateway{Options: o, session: newSession(), held: map[string]string{}, open: map[string]openCall{}, told: map[string]bool{}, reported: map[string]bool{},
		monitor: aicontainment.NewToolIntegrityMonitor()}
	g.Orders, g.Private = cmp.Or(o.Orders, ContentWatch), cmp.Or(o.Private, ContentWatch)
	if err := g.checkModes(); err != nil {
		return 1, err
	}
	if err := os.MkdirAll(o.Folder, 0o700); err != nil {
		return 1, err
	}
	g.pins = PinFile(o.Folder, o.Name)
	// A list that is open from an earlier run counts as read to its end, or a
	// server that never ends its list could add tools for ever.
	if _, err := ChangePins(g.pins, func(p *Pins) bool {
		before := p.Complete
		p.Complete = before || len(p.Tools)+len(p.Waiting) > 0
		return p.Complete != before
	}); err != nil {
		return 1, err
	}
	if g.Orders != ContentOff {
		go orderReader() // takes a moment, and the first answer should not wait for it
	}
	if o.Record {
		g.record.path = RecordFile(o.Folder, o.Name)
	}
	if o.URL != "" {
		if err := g.runRemote(ctx); err != nil {
			return 1, err
		}
		return 0, nil
	}

	cmd := exec.Command(o.Command[0], o.Command[1:]...)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool { // the key of the engine is not for the server
		return strings.HasPrefix(strings.ToUpper(v), "ONESEC_API_KEY=")
	})
	cmd.Stderr = o.Problems
	input, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	output, serverOut, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer output.Close()
	cmd.Stdout = serverOut
	cmd.WaitDelay = drainWait
	prepare(cmd)
	err = cmd.Start()
	_ = serverOut.Close()
	if err != nil {
		return 1, fmt.Errorf("the server did not start: %w", err)
	}
	release, err := contain(cmd)
	if err != nil {
		kill(cmd)
		_ = cmd.Wait()
		return 1, err
	}
	defer release()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, stopSignals()...)
	defer signal.Stop(signals)
	defer keepPipe()()
	fromClient, fromServer, ended := make(chan error, 1), make(chan error, 1), make(chan struct{})
	go func() {
		fromClient <- g.clientToServer(ctx, input)
		_ = input.Close()
	}()
	go func() { fromServer <- g.serverToClient(output) }()
	go func() { _ = cmd.Wait(); close(ended) }()

	var failed error
	read := false // the output of the server was read to its end
	after := func(wait time.Duration) bool {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			select {
			case <-ended:
				return true
			case err := <-fromServer: // keep reading the end of the output
				read, fromServer = true, nil
				failed = errors.Join(failed, err)
			case <-timer.C:
				return false
			}
		}
	}
	wait := closeWait
	select {
	case failed = <-fromClient:
	case failed = <-fromServer:
		read, fromServer = true, nil
		_ = input.Close()
	case <-ended:
	case <-signals:
		_ = input.Close()
		wait = 0
	case <-ctx.Done():
		_ = input.Close()
		wait = 0
	}
	if failed != nil { // a message over the limit or a client that is gone
		wait = 0
	}
	if !after(wait) {
		ask(cmd)
		if !after(stopWait) {
			kill(cmd)
			<-ended
		}
	}
	if !read {
		select {
		case err := <-fromServer:
			failed = errors.Join(failed, err)
		case <-time.After(drainWait): // a helper of the server still holds the output open
		}
	}
	g.finish()
	return exitCode(cmd.ProcessState), failed
}

func newSession() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "mcp-" + hex.EncodeToString(b[:])
}

func (g *gateway) finish() {
	waitFor(&g.reports, 3*time.Second)
	g.mu.Lock()
	if g.refused+g.heldBack+g.partly+g.dropped+g.record.lost+g.unsaid+g.unreported > 0 {
		g.say("", "calls: %d, refused: %d, answers held back: %d, calls and answers not read to their end: %d, finds not reported to the engine: %d, unclear messages dropped: %d, lines of the record lost: %d, messages like this one lost: %d",
			g.number, g.refused, g.heldBack, g.partly, g.unreported, g.dropped, g.record.lost, g.unsaid)
	}
	g.quiet = true
	g.mu.Unlock()
	waitFor(&g.said, time.Second)
}

func waitFor(group *sync.WaitGroup, limit time.Duration) {
	done := make(chan struct{})
	go func() { group.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
	}
}

// say writes to the person. With a key, the same message comes only once. The
// caller holds the lock, so it must not wait for a client that never reads this.
func (g *gateway) say(once, format string, a ...any) {
	if once != "" {
		if g.told[once] || len(g.told) > 1000 {
			return
		}
		g.told[once] = true
	}
	if g.quiet {
		return
	}
	if g.lines == nil {
		g.lines = make(chan string, 200)
		go func() {
			for line := range g.lines {
				_, _ = io.WriteString(g.Problems, line)
				g.said.Done()
			}
		}()
	}
	g.said.Add(1)
	select {
	case g.lines <- fmt.Sprintf("1sec mcp-gateway %s: %s\n", g.Name, core.PlainText(fmt.Sprintf(format, a...), 1000)):
	default:
		g.said.Done()
		g.unsaid++
	}
}

func (g *gateway) drop(from string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropped++
	g.say("drop "+from, "a message from the %s was not valid or could be read in two ways, and was not passed on", from)
}

func (g *gateway) toClient(message []byte) error {
	g.out.Lock()
	defer g.out.Unlock()
	_, err := g.Out.Write(append(slices.Clip(message), '\n'))
	return err
}

func (g *gateway) clientToServer(ctx context.Context, server io.Writer) error {
	in := bufio.NewReaderSize(g.In, 64<<10)
	for {
		line, err := readMessage(in)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(line) == 0 {
			return nil
		}
		parts, list, unclear := split(line)
		if unclear != nil {
			g.drop("client")
			if err := g.toClient(encode(failure(nil, -32700, "this message could not be read"))); err != nil {
				return err
			}
			continue
		}
		var pass, answers []json.RawMessage
		changed := false
		for _, part := range parts {
			next, answer := g.fromClient(ctx, part)
			changed = changed || next == nil || &next[0] != &part[0]
			if next != nil {
				pass = append(pass, next)
			} else if answer != nil {
				answers = append(answers, answer)
			}
		}
		if len(answers) > 0 {
			if err := g.toClient(join(answers, list)); err != nil {
				return err
			}
		}
		if len(pass) == 0 {
			continue
		}
		if changed {
			line = join(pass, list)
		}
		if _, err := server.Write(append(line, '\n')); err != nil {
			if errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrClosed) {
				return nil // the server ended, and its exit code says how
			}
			return nil
		}
	}
}

func failure(id json.RawMessage, code int, message string) any {
	if id == nil {
		id = json.RawMessage("null")
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}}
}

// fromClient returns the message to pass on, or nil. Then answer goes back
// instead; it is nil for a notification.
func (g *gateway) fromClient(ctx context.Context, raw json.RawMessage) (next, answer json.RawMessage) {
	m, err := parseObject(raw, "jsonrpc", "id", "method", "params", "result", "error")
	if err != nil {
		g.drop("client")
		return nil, encode(failure(nil, -32600, "this message could be read in two ways"))
	}
	method := str(m["method"])
	if method != "tools/call" {
		if method == "initialize" || method == "server/discover" {
			g.learnClient(m["params"])
		}
		return raw, nil
	}
	id, hasID := m["id"]
	params, err := parseObject(m["params"], "name", "arguments", "_meta", "task")
	if err != nil || hasID && !isID(id) || !noDoubles(raw) {
		g.drop("client")
		if !isID(id) {
			id = nil
		}
		return nil, encode(failure(id, -32600, "this tool call could be read in two ways"))
	}
	tool := str(params["name"])
	inside := g.readContent(params["arguments"], tool, false)
	if !bytes.Equal(inside.value, params["arguments"]) {
		params["arguments"] = inside.value
		m["params"] = encode(params)
		raw = encode(m)
	}
	var arguments map[string]any
	if given := params["arguments"]; len(given) > 0 && !bytes.Equal(given, []byte("null")) && json.Unmarshal(given, &arguments) != nil {
		arguments = map[string]any{"arguments": "[not an object]"}
	}
	number, reason := g.decide(ctx, tool, arguments, inside)
	if reason == "" {
		if hasID {
			g.mu.Lock()
			if len(g.open) < maxOpenCalls {
				g.open[string(id)] = openCall{number, tool, time.Now()}
			}
			g.mu.Unlock()
		}
		return raw, nil
	}
	if !hasID {
		return nil, nil
	}
	if _, task := params["task"]; task { // the client waits for a task here, not for a result
		return nil, encode(failure(id, -32000, agentcall.Refusal(reason)))
	}
	result := map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": agentcall.Refusal(reason)}}}
	if meta, err := parseObject(params["_meta"]); err == nil && meta["io.modelcontextprotocol/protocolVersion"] != nil {
		result["resultType"] = "complete" // needed since the version of July 2026
	}
	return nil, encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (g *gateway) learnClient(params json.RawMessage) {
	all, err := parseObject(params)
	if err != nil {
		return
	}
	info, err := parseObject(all["clientInfo"])
	if err != nil {
		meta, _ := parseObject(all["_meta"])
		info, _ = parseObject(meta["io.modelcontextprotocol/clientInfo"])
	}
	g.mu.Lock()
	g.assistant = core.PlainText(str(info["name"]), 100)
	g.mu.Unlock()
}

// decide records one call and returns why it is refused, or "".
func (g *gateway) decide(ctx context.Context, tool string, arguments map[string]any, inside content) (number int, reason string) {
	g.mu.Lock()
	g.number++
	number = g.number
	assistant, heldFor := g.assistant, g.held[tool]
	g.mu.Unlock()

	local := ""
	switch {
	case tool == "" || len(tool) > 200:
		local = "the call names no usable tool"
	case len(g.Allow) > 0 && !slices.Contains(g.Allow, tool):
		local = "tool " + quote(tool) + " is not one of the tools this gateway allows"
	case heldFor != "":
		local = "tool " + quote(tool) + " " + heldFor + notApproved
	default:
		local = cmp.Or(g.unknown(tool), inside.refuse)
	}

	verdict := aicontainment.AgentVerdict{Decision: aicontainment.AgentAllow}
	var err error
	if g.Client != nil {
		call := aicontainment.AgentCall{Agent: g.Agent, Session: g.session, Assistant: assistant, Via: "gateway", Tool: "mcp__" + g.Name + "__" + tool, Arguments: arguments, Enforced: !g.Watch}
		if tool == "" || len(tool) > 200 {
			call.Tool = "mcp__" + g.Name + "__(no name)"
		}
		if !g.Watch {
			call.Refused = local
		}
		verdict, err = g.Client.Ask(ctx, call)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case err != nil:
		g.say("engine "+err.Error(), "%v", err)
		if verdict.Rule == aicontainment.RulePaused { // known from before this session
		} else if g.paused != "" {
			verdict = aicontainment.AgentVerdict{Decision: aicontainment.AgentRefuse, Rule: aicontainment.RulePaused, Reason: g.paused}
		} else if g.RefuseUnreachable || agentcall.Unjudged(err) {
			verdict = aicontainment.AgentVerdict{Decision: aicontainment.AgentRefuse, Reason: "no check was possible: " + err.Error()}
		}
	case verdict.Rule == aicontainment.RulePaused:
		g.paused = verdict.Reason
	case g.Client != nil && local == "":
		g.paused = ""
	}
	if verdict.Decision == aicontainment.AgentRefuse {
		reason = verdict.Reason
	}
	if local != "" {
		reason = local
	}
	decision := "allowed"
	if reason != "" {
		decision = "refused"
		if g.Watch && verdict.Rule != aicontainment.RulePaused {
			decision = "observed"
		} else if verdict.Rule == aicontainment.RulePaused {
			reason = verdict.Reason
		}
	}
	e := entry{Session: g.session, Number: number, Tool: redact.Cut(core.PlainText(tool, 200), 300), Decision: decision, Reason: reason, Found: inside.found}
	if len(arguments) > 0 {
		e.Arguments = arguments
	}
	g.record.write(e)
	if decision != "refused" {
		return number, ""
	}
	g.refused++
	return number, reason
}

const notApproved = ", and a person has not approved it yet"

// unknown refuses a tool that waits for a person since an earlier session, and
// one that is not in the finished list. Without any list, a client called from
// memory and there is nothing to compare with.
func (g *gateway) unknown(tool string) string {
	pins, err := ReadPins(g.pins)
	if err != nil {
		return "the list of approved tools cannot be read"
	}
	if held, waits := pins.Waiting[tool]; waits && !(g.AllowNew && held.Why == isNew) {
		return "tool " + quote(tool) + " " + held.Why + notApproved
	}
	if _, pinned := pins.Tools[tool]; pinned || g.AllowNew || !pins.Complete {
		return ""
	}
	return "tool " + quote(tool) + " is not one of the approved tools of this server"
}

func quote(name string) string { return fmt.Sprintf("%+q", redact.Cut(name, 200)) }

func (g *gateway) serverToClient(server io.Reader) error {
	in := bufio.NewReaderSize(server, 64<<10)
	for {
		line, err := readMessage(in)
		if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := g.serverMessage(line); err != nil {
			return err
		}
	}
}

// serverMessage checks one line of the server and passes it on. The error is
// that of the client's side.
func (g *gateway) serverMessage(line []byte) error {
	parts, list, unclear := split(line)
	if unclear != nil {
		g.drop("server")
		return nil
	}
	changed := false
	pass := parts[:0:0]
	for _, part := range parts {
		next, ok := g.fromServer(part)
		changed = changed || !ok || len(next) != len(part) || &next[0] != &part[0]
		if ok {
			pass = append(pass, next)
		}
	}
	if len(pass) == 0 {
		return nil
	}
	if changed {
		line = join(pass, list)
	}
	return g.toClient(line)
}

// fromServer returns the message to pass on. A list of tools is known by its
// form and not by the question, so no answer can hide one.
func (g *gateway) fromServer(raw json.RawMessage) (json.RawMessage, bool) {
	m, err := parseObject(raw, "jsonrpc", "id", "method", "params", "result", "error")
	if err != nil {
		g.drop("server")
		return nil, false
	}
	given := m["result"]
	var result object
	if len(given) > 0 && given[0] == '{' {
		if result, err = parseObject(given, "tools", "nextCursor", "content", "contents", "structuredContent", "isError"); err != nil {
			return g.unclearAnswer(m)
		}
	}
	if hasValue(given) && hasValue(m["error"]) { // the client could take either
		return g.unclearAnswer(m)
	}
	var call openCall
	if _, isRequest := m["method"]; !isRequest {
		call = g.take(m["id"])
	}
	failed := result == nil || bytes.Equal(result["isError"], []byte("true"))
	changed, found, held := g.readAnswer(m, result, call.tool)
	if call.number > 0 {
		e := entry{Session: g.session, Number: call.number, Result: "ok", Found: found, Bytes: len(raw), Millis: time.Since(call.start).Milliseconds()}
		if failed {
			e.Result = "error"
		}
		if held != nil {
			e.Result = "held back"
		}
		g.record.write(e)
	}
	if held != nil {
		return held, true
	}
	if changed {
		raw = encode(m)
		result, _ = parseObject(m["result"])
	}
	var tools []json.RawMessage
	if given, ok := result["tools"]; !ok || json.Unmarshal(given, &tools) != nil {
		return raw, true
	}
	next, more := result["nextCursor"]
	keep, err := g.checkTools(tools, more && !bytes.Equal(next, []byte("null")))
	if err != nil {
		g.mu.Lock()
		g.say("pins", "the tools cannot be compared with the approved ones: %v", err)
		g.mu.Unlock()
		if keep = []json.RawMessage{}; g.Watch {
			keep = tools
		}
	}
	if len(keep) == len(tools) {
		return raw, true
	}
	result["tools"] = encode(keep)
	m["result"] = encode(result)
	return encode(m), true
}

// unclearAnswer puts an error in the place of an answer that could be read in two
// ways, so that the client does not wait for ever.
func (g *gateway) unclearAnswer(m object) (json.RawMessage, bool) {
	g.drop("server")
	if _, isRequest := m["method"]; isRequest || !isID(m["id"]) {
		return nil, false
	}
	if call := g.take(m["id"]); call.number > 0 {
		g.record.write(entry{Session: g.session, Number: call.number, Result: "held back", Found: []string{"could be read in two ways"}, Millis: time.Since(call.start).Milliseconds()})
	}
	return encode(failure(m["id"], -32000, "1-SEC did not pass on this answer, because it could be read in two ways. Tell the person.")), true
}

func hasValue(field json.RawMessage) bool {
	return len(field) > 0 && !bytes.Equal(field, []byte("null"))
}

// take returns the call that an answer belongs to. Its number is 0 if there is none.
func (g *gateway) take(id json.RawMessage) openCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	call := g.open[string(id)]
	delete(g.open, string(id))
	return call
}

// checkTools compares a page of the list with the pinned tools, and returns
// the tools that the client may see.
func (g *gateway) checkTools(tools []json.RawMessage, more bool) ([]json.RawMessage, error) {
	type item struct {
		raw  json.RawMessage
		name string
		d    Definition
		text string
	}
	var items []item
	held := map[string]string{}
	free := []string{}
	var fresh []map[string]any
	for _, raw := range tools {
		name, d, text, err := define(raw)
		if err != nil {
			g.mu.Lock()
			g.say("tool "+err.Error(), "a tool is not shown: %v", err)
			g.mu.Unlock()
			continue
		}
		items = append(items, item{raw, name, d, text})
	}
	_, err := ChangePins(g.pins, func(p *Pins) bool {
		dirty := false
		for _, it := range items {
			pinned, known := p.Tools[it.name]
			if known && pinned.Hash == it.d.Hash {
				if _, waits := p.Waiting[it.name]; waits { // it is again what was approved
					delete(p.Waiting, it.name)
					dirty = true
				}
				free = append(free, it.name)
				continue
			}
			why, orders := "", ""
			if g.monitor.Analyze(it.name, it.text, g.Name, it.d.Hash).Poisoned {
				orders = it.text
			}
			if known {
				why = "changed since it was approved (" + strings.Join(Changed(pinned, it.d), ", ") + ")"
			} else if orders != "" {
				why = "has a description that gives orders to the assistant"
			} else if p.Complete && !g.AllowNew {
				why = isNew
			}
			if why == "" && len(p.Tools) < maxTools {
				p.Tools[it.name], dirty = it.d, true
				delete(p.Waiting, it.name)
				fresh = append(fresh, g.report(it.raw, it.name, "", ""))
				free = append(free, it.name)
				continue
			}
			if why == "" {
				why = "is more than this gateway can remember"
			}
			held[it.name] = why
			if before, waits := p.Waiting[it.name]; (!waits || before.Hash != it.d.Hash) && len(p.Waiting) < maxTools {
				p.Waiting[it.name], dirty = Waiting{it.d, why}, true
				fresh = append(fresh, g.report(it.raw, it.name, pinned.Hash, orders))
			}
		}
		if !more && !p.Complete {
			p.Complete, dirty = true, true
		}
		return dirty
	})
	if err != nil {
		return nil, err
	}

	g.mu.Lock()
	for _, name := range free {
		delete(g.held, name)
	}
	for name, why := range held {
		if len(g.held) < 2*maxTools {
			g.held[name] = why
		}
		action := "is held back"
		if g.Watch {
			action = "would be held back"
		}
		g.say("held "+name+why, "tool %s %s: it %s. See it with 1sec mcp-gateway --name %s --changes", quote(name), action, why, g.Name)
	}
	g.mu.Unlock()
	g.send(fresh)

	keep := []json.RawMessage{}
	for _, it := range items {
		if _, no := held[it.name]; !g.Watch && (no || len(g.Allow) > 0 && !slices.Contains(g.Allow, it.name)) {
			continue
		}
		keep = append(keep, it.raw)
	}
	return keep, nil
}

// report describes a new or changed tool for the engine, which looks for
// orders in it and raises the alert.
func (g *gateway) report(raw json.RawMessage, name, before, orders string) map[string]any {
	tool, _ := parseObject(raw)
	description := str(tool["description"])
	if orders != "" {
		description = orders // they can be in any part, and the engine reads this one
	}
	details := map[string]any{"agent_id": g.Agent, "tool_name": name, "server_name": g.Name, "via": "gateway",
		"description": redact.Cut(redact.Text(description), 16<<10), "parameters": redact.Cut(redact.Text(string(tool["inputSchema"])), 16<<10)}
	if before != "" {
		details["changed_from"] = before
	}
	if at, err := RemoteAddress(g.URL); err == nil {
		details["mcp_server_url"] = at.Scheme + "://" + at.Host + pathWithoutKeys(at.Path) // the rest can hold a key
	}
	return details
}

var plainPiece = regexp.MustCompile(`^(?:[A-Za-z]*|[vV]?[0-9]{1,4})$`)

// pathWithoutKeys hides the parts of a path that look like a key: long, with
// letters and digits mixed. "my-company-tools-v2" is a name.
func pathWithoutKeys(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if len(part) >= 20 && strings.ContainsAny(part, "0123456789") && slices.ContainsFunc(strings.FieldsFunc(part, func(r rune) bool { return strings.ContainsRune("-_.", r) }),
			func(piece string) bool { return !plainPiece.MatchString(piece) }) {
			parts[i] = "***"
		}
	}
	return strings.Join(parts, "/")
}

func (g *gateway) send(tools []map[string]any) {
	if g.Client == nil || len(tools) == 0 {
		return
	}
	g.reports.Add(1)
	go func() {
		defer g.reports.Done()
		for i, details := range tools {
			kind := "mcp_tool_list"
			if details["changed_from"] != nil {
				kind = "tool_update"
			}
			if err := g.Client.Report(context.Background(), kind, "an MCP server offers a tool", details); err != nil {
				g.mu.Lock()
				g.say("report", "%d new or changed tools were not reported to the engine: %v", len(tools)-i, err)
				g.mu.Unlock()
				return
			}
		}
	}()
}
