package mcpgate

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// stream reads the answers of one question, or the messages that an older
// server sends by itself. Then q is nil.
type stream struct {
	r     *remote
	q     *question
	alive func()
	keep  bool // do not pass the messages on

	last  string        // ID of the last event, to read on after a cut
	retry time.Duration // what the server asks to wait before that
	count int           // messages
}

func (s *stream) wait(tries int) time.Duration {
	wait := s.retry
	if wait == 0 {
		wait = time.Duration(tries) * time.Second
	}
	return min(max(wait, 100*time.Millisecond), 30*time.Second)
}

// read follows the events until the answer is there or the stream ends:
// https://html.spec.whatwg.org/multipage/server-sent-events.html
func (s *stream) read(body io.Reader) (answered bool, err error) {
	in := bufio.NewReaderSize(body, 64<<10)
	var data []byte
	kind, lines := "", 0
	for {
		line, err := eventLine(in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return false, plainError(err)
		}
		s.alive()
		if len(line) == 0 {
			message := data
			ours := lines > 0 && len(bytes.TrimSpace(data)) > 0 && (kind == "" || kind == "message")
			data, kind, lines = nil, "", 0
			if ours {
				if answered, err := s.receive(message); answered || err != nil {
					return answered, err
				}
			}
			continue
		}
		name, value, _ := strings.Cut(string(line), ":") // a comment has an empty name
		value = strings.TrimPrefix(value, " ")
		switch name {
		case "data":
			if lines++; lines > 1 {
				data = append(data, '\n')
			}
			if len(data)+len(value) > maxMessage {
				return false, errTooLong
			}
			data = append(data, value...)
		case "event":
			kind = value
		case "id":
			if len(value) <= 1<<10 && headerValue(value) == value {
				s.last = value
			}
		case "retry":
			if ms, err := strconv.Atoi(value); err == nil && ms > 0 && ms < 1<<30 {
				s.retry = time.Duration(ms) * time.Millisecond
			}
		}
	}
}

func eventLine(in *bufio.Reader) (line []byte, err error) {
	for {
		part, err := in.ReadSlice('\n')
		if len(line)+len(part) > maxMessage+1<<10 {
			return nil, errTooLong
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, err // an event without its end does not count
		}
		return bytes.TrimRight(line, "\r\n"), nil
	}
}

// receive reads one message, or a list of them, and passes it on.
func (s *stream) receive(data []byte) (answered bool, err error) {
	s.count++
	var line bytes.Buffer
	if json.Compact(&line, bytes.TrimSpace(data)) != nil {
		return false, fmt.Errorf("%w: it is not JSON", errUnclear)
	}
	parts, list, err := split(line.Bytes())
	if err != nil {
		return false, err
	}
	pass := parts[:0:0]
	for _, part := range parts {
		m, err := parseObject(part)
		if err != nil {
			pass = append(pass, part) // the gateway says what is wrong with it
			continue
		}
		if _, asks := m["method"]; !asks {
			if s.q == nil || !bytes.Equal(m["id"], s.q.id) {
				continue // an answer to something that was not asked here
			}
			answered = true
			if s.q.method == "initialize" {
				result, _ := parseObject(m["result"])
				s.r.mu.Lock()
				s.r.version = headerValue(str(result["protocolVersion"]))
				s.r.mu.Unlock()
			}
			if s.q.modern {
				part = s.r.learnMirrors(part, m)
			}
		}
		pass = append(pass, part)
	}
	if s.keep || len(pass) == 0 || s.q != nil && s.q.ended.Load() {
		return answered, nil
	}
	return answered, s.r.deliver(join(pass, list))
}

// mirror is an argument whose value stands in a head line too.
type mirror struct {
	header string
	path   []string
}

const mirrorField = "x-mcp-header"

// learnMirrors notes which arguments the tools of a list want in head lines. The
// protocol wants a tool left out whose notes are not valid.
func (r *remote) learnMirrors(part json.RawMessage, m object) json.RawMessage {
	result, _ := parseObject(m["result"])
	var tools, keep []json.RawMessage
	if given, ok := result["tools"]; !ok || json.Unmarshal(given, &tools) != nil {
		return part
	}
	for _, raw := range tools {
		tool, err := parseObject(raw)
		if err != nil {
			keep = append(keep, raw)
			continue
		}
		name := str(tool["name"])
		found, ok := mirrors(tool["inputSchema"])
		if !ok {
			r.say("mirror "+name, "a tool is not shown: its notes for head lines are not valid (%s)", quote(name))
			continue
		}
		r.mu.Lock()
		if delete(r.mirrored, name); len(found) > 0 && len(r.mirrored) < maxTools {
			r.mirrored[name] = found
		}
		r.mu.Unlock()
		keep = append(keep, raw)
	}
	if len(keep) == len(tools) {
		return part
	}
	if keep == nil {
		keep = []json.RawMessage{}
	}
	result["tools"] = encode(keep)
	m["result"] = encode(result)
	return encode(m)
}

// mirrors finds the notes in a schema. They may stand only at properties that
// are reached through properties alone.
func mirrors(schema json.RawMessage) (found []mirror, ok bool) {
	if !bytes.Contains(schema, []byte(mirrorField)) {
		return nil, true
	}
	var whole any
	if json.Unmarshal(schema, &whole) != nil {
		return nil, false
	}
	names := map[string]bool{}
	ok = true
	var along func(node map[string]any, path []string)
	along = func(node map[string]any, path []string) {
		if note, set := node[mirrorField]; set {
			name, _ := note.(string)
			kind, _ := node["type"].(string)
			lower := strings.ToLower(name)
			if len(path) == 0 || !headerName(name) || names[lower] || kind != "string" && kind != "integer" && kind != "boolean" {
				ok = false
			}
			names[lower] = true
			found = append(found, mirror{name, path})
		}
		inside, _ := node["properties"].(map[string]any)
		for name, value := range inside {
			if next, isNode := value.(map[string]any); isNode {
				along(next, append(path[:len(path):len(path)], name))
			}
		}
	}
	top, _ := whole.(map[string]any)
	along(top, nil)
	return found, ok && len(found) == notes(whole)
}

func notes(v any) (n int) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			n += notes(item)
		}
	case map[string]any:
		for name, item := range v {
			if _, isText := item.(string); isText && name == mirrorField {
				n++
			}
			n += notes(item)
		}
	}
	return n
}

func headerName(name string) bool {
	return name != "" && len(name) <= 100 && !strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r))
	})
}

// value is what the arguments hold at this place.
func (m mirror) value(arguments json.RawMessage) (string, bool) {
	at := arguments
	for _, name := range m.path {
		inside, err := parseObject(at)
		if err != nil || !hasValue(inside[name]) {
			return "", false
		}
		at = inside[name]
	}
	if at[0] == '"' {
		return str(at), true
	}
	return string(at), at[0] != '{' && at[0] != '['
}

// headerValue writes a text so that it can stand in a head line.
func headerValue(text string) string {
	plain := strings.TrimSpace(text) == text && !(strings.HasPrefix(text, "=?base64?") && strings.HasSuffix(text, "?="))
	for i := 0; plain && i < len(text); i++ {
		plain = text[i] >= ' ' && text[i] <= '~' || text[i] == '\t'
	}
	if plain {
		return text
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(text)) + "?="
}
