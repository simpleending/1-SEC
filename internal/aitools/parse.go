package aitools

// Readers for the settings files of assistants: JSON with comments, and the
// part of TOML that Codex writes. A file outside that part is an error, so the
// report says "not read" and never guesses.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxDepth = 32

func parseJSON(data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(plainJSON(data), &out); err != nil {
		return nil, errors.New("not valid JSON") // the full text could show a part of a key
	}
	return out, nil
}

// plainJSON removes // and /* */ comments and commas before a closing bracket.
func plainJSON(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case c == '"':
			start := i
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			out = append(out, data[start:min(i+1, len(data))]...)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
			out = append(out, ' ')
		case c == '}' || c == ']':
			trimmed := bytes.TrimRight(out, " \t\r\n")
			if n := len(trimmed); n > 0 && trimmed[n-1] == ',' {
				out = trimmed[:n-1]
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// A date, or a number in another base.
var otherNumber = regexp.MustCompile(`^[+-]?\d[\w:.+-]*( \d\d:[\w:.+-]*)?$`)

type toml struct {
	text string
	at   int
}

func parseTOML(data []byte) (root map[string]any, err error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8 text")
	}
	p := &toml{text: strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")}
	root = map[string]any{}
	table := root
	for {
		p.skip(true)
		if p.at >= len(p.text) {
			return root, nil
		}
		if p.text[p.at] == '[' {
			list := strings.HasPrefix(p.text[p.at:], "[[")
			p.at++
			if list {
				p.at++
			}
			name, err := p.key()
			if err != nil {
				return nil, err
			}
			closing := "]"
			if list {
				closing = "]]"
			}
			if !p.take(closing) {
				return nil, p.fail()
			}
			if table, err = enter(root, name, list); err != nil {
				return nil, err
			}
		} else {
			if err := p.pair(table, 0); err != nil {
				return nil, err
			}
		}
		p.skip(false)
		if p.at < len(p.text) && p.text[p.at] != '\n' {
			return nil, p.fail()
		}
	}
}

func (p *toml) fail() error {
	return fmt.Errorf("line %d is not understood", 1+strings.Count(p.text[:min(p.at, len(p.text))], "\n"))
}

func (p *toml) skip(lines bool) {
	for p.at < len(p.text) {
		switch c := p.text[p.at]; {
		case c == ' ' || c == '\t' || lines && c == '\n':
			p.at++
		case c == '#':
			for p.at < len(p.text) && p.text[p.at] != '\n' {
				p.at++
			}
		default:
			return
		}
	}
}

func (p *toml) take(s string) bool {
	p.skip(false)
	if !strings.HasPrefix(p.text[p.at:], s) {
		return false
	}
	p.at += len(s)
	return true
}

func (p *toml) key() (parts []string, err error) {
	for {
		p.skip(false)
		if p.at >= len(p.text) || len(parts) > maxDepth {
			return nil, p.fail()
		}
		if c := p.text[p.at]; c == '"' || c == '\'' {
			part, err := p.quoted()
			if err != nil {
				return nil, err
			}
			parts = append(parts, part)
		} else {
			start := p.at
			for p.at < len(p.text) && (p.text[p.at] == '_' || p.text[p.at] == '-' || p.text[p.at] >= '0' && p.text[p.at] <= '9' ||
				p.text[p.at]|0x20 >= 'a' && p.text[p.at]|0x20 <= 'z') {
				p.at++
			}
			if p.at == start {
				return nil, p.fail()
			}
			parts = append(parts, p.text[start:p.at])
		}
		if !p.take(".") {
			return parts, nil
		}
	}
}

// enter opens a table below root. The last entry of a list is the open one.
func enter(at map[string]any, name []string, list bool) (map[string]any, error) {
	for i, part := range name {
		if i == len(name)-1 && list {
			all, ok := at[part].([]any)
			if at[part] != nil && !ok {
				return nil, errors.New("a name is used twice")
			}
			next := map[string]any{}
			at[part] = append(all, next)
			return next, nil
		}
		switch v := at[part].(type) {
		case nil:
			next := map[string]any{}
			at[part], at = next, next
		case map[string]any:
			at = v
		case []any:
			var last any
			if len(v) > 0 {
				last = v[len(v)-1]
			}
			next, ok := last.(map[string]any)
			if !ok {
				return nil, errors.New("a name is used twice")
			}
			at = next
		default:
			return nil, errors.New("a name is used twice")
		}
	}
	return at, nil
}

func (p *toml) pair(table map[string]any, depth int) error {
	name, err := p.key()
	if err != nil {
		return err
	}
	if !p.take("=") {
		return p.fail()
	}
	value, err := p.value(depth)
	if err != nil {
		return err
	}
	if table, err = enter(table, name[:len(name)-1], false); err != nil {
		return err
	}
	last := name[len(name)-1]
	if _, used := table[last]; used {
		return errors.New("a name is used twice")
	}
	table[last] = value
	return nil
}

func (p *toml) value(depth int) (any, error) {
	p.skip(false)
	if p.at >= len(p.text) || depth > maxDepth {
		return nil, p.fail()
	}
	switch p.text[p.at] {
	case '"', '\'':
		return p.quoted()
	case '[':
		p.at++
		list := []any{}
		for {
			p.skip(true)
			if p.take("]") {
				return list, nil
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			p.skip(true)
			if !p.take(",") {
				p.skip(true)
				if !p.take("]") {
					return nil, p.fail()
				}
				return list, nil
			}
		}
	case '{':
		p.at++
		table := map[string]any{}
		for {
			p.skip(true)
			if p.take("}") {
				return table, nil
			}
			if err := p.pair(table, depth+1); err != nil {
				return nil, err
			}
			p.skip(true)
			if !p.take(",") {
				p.skip(true)
				if !p.take("}") {
					return nil, p.fail()
				}
				return table, nil
			}
		}
	}
	start := p.at
	for p.at < len(p.text) && !strings.ContainsRune(",]}#\n", rune(p.text[p.at])) {
		p.at++
	}
	word := strings.TrimSpace(p.text[start:p.at])
	switch {
	case word == "":
		return nil, p.fail()
	case word == "true":
		return true, nil
	case word == "false":
		return false, nil
	}
	if n, err := strconv.ParseFloat(strings.ReplaceAll(word, "_", ""), 64); err == nil {
		return n, nil
	}
	if otherNumber.MatchString(word) {
		return word, nil
	}
	return nil, p.fail()
}

func (p *toml) quoted() (string, error) {
	quote := p.text[p.at : p.at+1]
	if long := strings.Repeat(quote, 3); strings.HasPrefix(p.text[p.at:], long) {
		p.at += 3
		start := p.at
		for p.at < len(p.text) && !strings.HasPrefix(p.text[p.at:], long) {
			if quote == `"` && p.text[p.at] == '\\' {
				p.at++
			}
			p.at++
		}
		if p.at >= len(p.text) {
			return "", p.fail()
		}
		body := p.text[start:p.at]
		p.at += 3
		for n := 0; n < 2 && strings.HasPrefix(p.text[p.at:], quote); n++ { // up to two quotes may stand before the end
			body += quote
			p.at++
		}
		body = strings.TrimPrefix(body, "\n")
		if quote == "'" {
			return body, nil
		}
		return p.unescape(body)
	}
	start := p.at + 1
	for p.at++; p.at < len(p.text) && p.text[p.at] != quote[0]; p.at++ {
		if p.text[p.at] == '\n' {
			return "", p.fail()
		}
		if quote == `"` && p.text[p.at] == '\\' {
			p.at++
		}
	}
	if p.at >= len(p.text) {
		return "", p.fail()
	}
	body := p.text[start:p.at]
	p.at++
	if quote == "'" {
		return body, nil
	}
	return p.unescape(body)
}

func (p *toml) unescape(body string) (string, error) {
	if !strings.Contains(body, `\`) {
		return body, nil
	}
	var out strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			out.WriteByte(body[i])
			continue
		}
		if i++; i >= len(body) {
			return "", p.fail()
		}
		switch c := body[i]; c {
		case 'b', 't', 'n', 'f', 'r', 'e', '"', '\\':
			out.WriteByte(map[byte]byte{'b': '\b', 't': '\t', 'n': '\n', 'f': '\f', 'r': '\r', 'e': 0x1b, '"': '"', '\\': '\\'}[c])
		case 'x', 'u', 'U':
			size := map[byte]int{'x': 2, 'u': 4, 'U': 8}[c]
			if i+size >= len(body) {
				return "", p.fail()
			}
			n, err := strconv.ParseUint(body[i+1:i+1+size], 16, 32)
			if err != nil {
				return "", p.fail()
			}
			out.WriteRune(rune(n)) // #nosec G115 -- WriteRune replaces what is no letter
			i += size
		case ' ', '\t', '\n': // the line goes on below
			rest := strings.TrimLeft(body[i:], " \t\n")
			if !strings.Contains(body[i:len(body)-len(rest)], "\n") {
				return "", p.fail()
			}
			i = len(body) - len(rest) - 1
		default:
			return "", p.fail()
		}
	}
	return out.String(), nil
}
