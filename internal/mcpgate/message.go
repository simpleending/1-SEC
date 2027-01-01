package mcpgate

// Reading JSON-RPC messages. The gateway and the other side must understand a
// message in the same way, or a call could pass as something else. So a message
// that two programs could read differently is not passed on.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxMessage = 64 << 20

var errTooLong = fmt.Errorf("a message is longer than %d MB", maxMessage>>20)

// readMessage returns the next line without its end.
func readMessage(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxMessage {
			return nil, errTooLong
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		// Some programs also end a line at a carriage return. JSON allows it
		// only between words, where a space means the same.
		line = bytes.TrimSpace(bytes.ReplaceAll(line, []byte{'\r'}, []byte{' '}))
		if err == nil && len(line) == 0 {
			continue
		}
		if len(line) > 0 && errors.Is(err, io.EOF) {
			err = nil // the last line may have no end; the next read says EOF again
		}
		return line, err
	}
}

type object map[string]json.RawMessage

var errUnclear = errors.New("the message is not clear")

// parseObject reads one level. Names that stand twice, or differ from a known
// name only in case, are refused: programs disagree on which one counts.
func parseObject(data []byte, known ...string) (object, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return nil, errUnclear
	}
	out := object{}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil, errUnclear
		}
		key, _ := name.(string)
		if _, twice := out[key]; twice {
			return nil, errUnclear
		}
		for _, k := range known {
			if key != k && strings.EqualFold(key, k) {
				return nil, errUnclear
			}
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, errUnclear
		}
		out[key] = value
	}
	return out, nil
}

// noDoubles checks every level for names that stand twice.
func noDoubles(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	type level struct {
		names map[string]bool // nil in a list
		value bool            // the next word is a value
	}
	var open []level
	for {
		word, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if mark, ok := word.(json.Delim); ok && (mark == '}' || mark == ']') {
			open = open[:len(open)-1]
			continue
		}
		if len(open) > 0 {
			at := &open[len(open)-1]
			if at.names != nil && !at.value {
				name, _ := word.(string)
				if at.names[name] {
					return false
				}
				at.names[name], at.value = true, true
				continue
			}
			at.value = false
		}
		if mark, ok := word.(json.Delim); ok {
			next := level{}
			if mark == '{' {
				next.names = map[string]bool{}
			}
			open = append(open, next)
		}
	}
}

// split returns the messages of a line. Older versions of MCP allow a list.
func split(line []byte) (parts []json.RawMessage, list bool, err error) {
	if !json.Valid(line) {
		return nil, false, errUnclear
	}
	switch line[0] {
	case '{':
		return []json.RawMessage{line}, false, nil
	case '[':
		if json.Unmarshal(line, &parts) != nil || len(parts) == 0 {
			return nil, true, errUnclear
		}
		return parts, true, nil
	}
	return nil, false, errUnclear
}

func join(parts []json.RawMessage, list bool) []byte {
	if !list {
		return parts[0]
	}
	out := []byte{'['}
	for i, part := range parts {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, part...)
	}
	return append(out, ']')
}

func str(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// isID: a request needs text or a number. Anything else gets no answer.
func isID(raw json.RawMessage) bool {
	return len(raw) > 0 && (raw[0] == '"' || raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9')
}

func encode(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}
