package filecheck

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

// Every format is read into the same small tree, so that all checks can tell
// "not set" from "filled in later".
type kind uint8

const (
	null   kind = iota
	scalar      // text is the whole value
	list
	dict
	later // known only at deployment; text and suffix are its fixed start and end
)

type value struct {
	kind   kind
	tagged bool // a dict made from a short tag such as !Ref
	open   bool // a dict where a missing key could still be filled in
	ref    bool // later, but certainly the name of something and not a wildcard
	line   int
	end    int // last line of this block
	text   string
	suffix string
	sample string // what a later value looks like, when it is made of names only
	items  []*value
	keys   []string
	lines  []int // of the keys
	fields map[string]*value
}

const (
	maxDepth  = 100
	maxValues = 500_000 // in one file, after YAML aliases are written out
)

var (
	errDeep  = fmt.Errorf("nested deeper than %d levels", maxDepth)
	errLarge = fmt.Errorf("more than %d values, counting repeated YAML aliases", maxValues)
)

func unsure(line int) *value { return &value{kind: later, line: line} }

// get follows a path. Nothing on the way is nil. A list with one entry stands for
// that entry, which is how Terraform writes a nested block.
func (v *value) get(path ...string) *value {
	for _, key := range path {
		if v != nil && v.kind == list && len(v.items) < 2 {
			if len(v.items) == 0 {
				return nil
			}
			v = v.items[0]
		}
		if v == nil || v.kind == null {
			return nil
		}
		if v.kind == later {
			return v
		}
		next, ok := v.fields[key]
		switch {
		case ok:
			v = next
		case v.kind != dict || v.open:
			return unsure(v.line)
		default:
			return nil
		}
	}
	if v != nil && v.kind == null {
		return nil
	}
	return v
}

// at is get for a path with dots.
func (v *value) at(path string) *value { return v.get(strings.Split(path, ".")...) }

// each returns the entries of a list. A single value stands for a list of one.
// known is false when there can be more entries.
func (v *value) each() (items []*value, known bool) {
	switch {
	case v == nil || v.kind == null:
		return nil, true
	case v.kind == later:
		return nil, false
	case v.kind == list:
		return v.items, true
	}
	return []*value{v}, true
}

// str is the text of a known scalar, or empty.
func (v *value) str() string {
	if v != nil && v.kind == scalar {
		return v.text
	}
	return ""
}

type answer uint8

const (
	absent answer = iota
	no
	yes
	unclear
)

// truth reads a switch. YAML of Kubernetes and CloudFormation also takes yes and on.
func (v *value) truth() answer {
	if v == nil || v.kind == null {
		return absent
	}
	if v.kind == scalar {
		switch strings.ToLower(v.text) {
		case "true", "yes", "on", "y":
			return yes
		case "false", "no", "off", "n":
			return no
		}
	}
	return unclear
}

func (v *value) number() (int64, answer) {
	if v == nil || v.kind == null {
		return 0, absent
	}
	if v.kind == scalar {
		if n, err := strconv.ParseInt(v.text, 0, 64); err == nil {
			return n, yes
		}
		if f, err := strconv.ParseFloat(v.text, 64); err == nil && f == float64(int64(f)) {
			return int64(f), yes
		}
	}
	return 0, unclear
}

// is compares with fixed texts, letter case aside.
func (v *value) is(texts ...string) answer {
	if v == nil || v.kind == null {
		return absent
	}
	if v.kind == scalar {
		for _, t := range texts {
			if strings.EqualFold(v.text, t) {
				return yes
			}
		}
		return no
	}
	if v.kind != later {
		return unclear
	}
	for _, t := range texts {
		if !v.ref && len(t) >= len(v.text)+len(v.suffix) && strings.HasPrefix(t, v.text) && strings.HasSuffix(t, v.suffix) {
			return unclear
		}
	}
	return no
}

// endsWith is also sure about a value with a fixed end.
func (v *value) endsWith(s string) answer {
	switch {
	case v == nil || v.kind == null:
		return absent
	case v.kind == scalar && strings.HasSuffix(v.text, s), v.kind == later && strings.HasSuffix(v.suffix, s):
		return yes
	case v.kind == scalar, v.ref, v.kind == later && len(v.suffix) >= len(s):
		return no
	}
	return unclear
}

// reader turns one file into values and counts them.
type reader struct {
	count  int
	offset int // lines before this YAML document
}

func (r *reader) add(depth int) error {
	if r.count++; r.count > maxValues {
		return errLarge
	}
	if depth > maxDepth {
		return errDeep
	}
	return nil
}

// put adds a key. A key that stands twice has no certain value, because programs
// differ in which one they take.
func (v *value) put(key string, line int, item *value) {
	if _, twice := v.fields[key]; twice {
		v.fields[key] = unsure(line)
		return
	}
	v.keys, v.lines = append(v.keys, key), append(v.lines, line)
	v.fields[key] = item
}

func (r *reader) yaml(n *yaml.Node, depth int) (*value, error) {
	if err := r.add(depth); err != nil {
		return nil, err
	}
	v := &value{line: n.Line + r.offset}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return v, nil
		}
		return r.yaml(n.Content[0], depth)
	case yaml.AliasNode:
		return r.yaml(n.Alias, depth+1)
	case yaml.ScalarNode:
		if n.Tag != "!!null" {
			v.kind, v.text = scalar, n.Value
		}
	case yaml.SequenceNode:
		v.kind = list
		for _, c := range n.Content {
			item, err := r.yaml(c, depth+1)
			if err != nil {
				return nil, err
			}
			v.items = append(v.items, item)
		}
	case yaml.MappingNode:
		v.kind, v.fields = dict, map[string]*value{}
		var merged []*value
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			item, err := r.yaml(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			switch {
			case key.Tag == "!!merge":
				more, known := item.each()
				merged = append(merged, more...)
				v.open = v.open || !known
			case key.Kind != yaml.ScalarNode:
				v.open = true // {{ .Values.x }} without quotes reads as a map in a map
			default:
				v.put(key.Value, key.Line+r.offset, item)
			}
		}
		for _, m := range merged { // the first one wins, and a key of the map itself before all
			for i, key := range m.keys {
				if _, ok := v.fields[key]; !ok {
					v.put(key, m.lines[i], m.fields[key])
				}
			}
			v.open = v.open || m.kind != dict || m.open
		}
	}
	if name, ok := strings.CutPrefix(n.Tag, "!"); ok && !strings.HasPrefix(name, "!") && name != "" {
		if name != "Ref" && name != "Condition" {
			name = "Fn::" + name
		}
		return &value{kind: dict, tagged: true, line: v.line, keys: []string{name}, lines: []int{v.line}, fields: map[string]*value{name: v}}, nil
	}
	return v, nil
}

// readJSON reads every JSON value in the text, with the lines.
func (r *reader) readJSON(data []byte) ([]*value, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	line, seen := 1, 0
	here := func() int {
		at := int(d.InputOffset())
		line += bytes.Count(data[seen:at], []byte{'\n'})
		seen = at
		return line
	}
	inside := func() (json.Token, error) { // the text may not end here
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return t, err
	}
	var next func(t json.Token, depth int) (*value, error)
	next = func(t json.Token, depth int) (*value, error) {
		if err := r.add(depth); err != nil {
			return nil, err
		}
		v := &value{line: here()}
		switch t := t.(type) {
		case nil:
		case json.Delim:
			if v.kind = list; t == '{' {
				v.kind, v.fields = dict, map[string]*value{}
			}
			for d.More() {
				key, at := "", 0
				if v.kind == dict {
					k, err := inside()
					if err != nil {
						return nil, err
					}
					key, at = k.(string), here()
				}
				t, err := inside()
				if err != nil {
					return nil, err
				}
				item, err := next(t, depth+1)
				if err != nil {
					return nil, err
				}
				if v.kind == dict {
					v.put(key, at, item)
				} else {
					v.items = append(v.items, item)
				}
			}
			if _, err := inside(); err != nil {
				return nil, err
			}
		default:
			v.kind, v.text = scalar, fmt.Sprint(t)
		}
		return v, nil
	}
	var docs []*value
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return docs, err
		}
		v, err := next(t, 0)
		if err != nil {
			return docs, err
		}
		docs = append(docs, v)
	}
}

// readYAML reads the documents of one part of a file, which starts after offset lines.
func (r *reader) readYAML(part []byte, offset int) (docs []*value, err error) {
	defer func() {
		if p := recover(); p != nil {
			docs, err = nil, errors.New("the YAML reader failed on it")
		}
	}()
	r.offset = offset
	d := yaml.NewDecoder(bytes.NewReader(part))
	for {
		var n yaml.Node
		if err := d.Decode(&n); errors.Is(err, io.EOF) {
			return docs, nil
		} else if err != nil {
			return docs, err
		}
		v, err := r.yaml(&n, 0)
		if err != nil {
			return docs, err
		}
		docs = append(docs, v)
	}
}

// setEnds gives each block its last line, for comments that skip a check.
func (v *value) setEnds(end int) {
	if v == nil {
		return
	}
	v.end = max(v.line, end)
	for i, key := range v.keys {
		last := v.end
		if i+1 < len(v.keys) {
			last = v.lines[i+1] - 1
		}
		v.fields[key].setEnds(last)
	}
	for i, item := range v.items {
		last := v.end
		if i+1 < len(v.items) {
			last = v.items[i+1].line - 1
		}
		item.setEnds(last)
	}
}

// change replaces scalars and tagged parts all through the tree.
func (v *value) change(f func(*value) *value) *value {
	if v == nil {
		return nil
	}
	for i, item := range v.items {
		v.items[i] = item.change(f)
	}
	for key, item := range v.fields {
		v.fields[key] = item.change(f)
	}
	return f(v)
}

// template marks a text with a placeholder as filled in later and keeps the fixed
// start and end, so "{{ .repo }}:latest" is still known to end in :latest.
func template(v *value, marks ...string) *value {
	first, last := -1, -1
	for _, m := range marks {
		if i := strings.Index(v.text, m); i >= 0 && (first < 0 || i < first) {
			first = i
		}
	}
	if v.kind != scalar || first < 0 {
		return v
	}
	for _, closing := range []string{"}", ">", ")"} {
		last = max(last, strings.LastIndex(v.text, closing))
	}
	out := &value{kind: later, line: v.line, end: v.end, text: v.text[:first]}
	if last > first {
		out.suffix = v.text[last+1:]
	}
	return out
}

// plainText removes a byte order mark and turns UTF-16, which Windows PowerShell
// writes for "> file", into UTF-8.
func plainText(data []byte) ([]byte, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte("\xff\xfe")):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte("\xfe\xff")):
		order = binary.BigEndian
	}
	if order != nil {
		data = data[2:]
		units := make([]uint16, len(data)/2)
		for i := range units {
			units[i] = order.Uint16(data[2*i:])
		}
		data = []byte(string(utf16.Decode(units)))
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("not a text file")
	}
	return data, nil
}

// texts returns the known texts of a list and whether the list is fully known.
func (v *value) texts() (out []string, known bool) {
	items, known := v.each()
	for _, item := range items {
		if item.kind == scalar {
			out = append(out, item.text)
		} else {
			known = false
		}
	}
	return out, known
}

func anyOf(list []string, want ...string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return slices.Contains(want, s) })
}
