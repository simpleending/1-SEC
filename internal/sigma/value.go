package sigma

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// node is one part of a rule.
type node interface{ eval(*Event) bool }

type (
	anyOf []node
	allOf []node
	not   struct{ node }
)

func (n anyOf) eval(e *Event) bool {
	return slices.ContainsFunc(n, func(c node) bool { return c.eval(e) })
}
func (n allOf) eval(e *Event) bool {
	return !slices.ContainsFunc(n, func(c node) bool { return !c.eval(e) })
}
func (n not) eval(e *Event) bool { return !n.node.eval(e) }

// field compares the values of one field, or all text when it has no name.
type field struct {
	name  string
	check func(*Event, any) bool
}

func (f field) eval(e *Event) bool {
	if f.name == "" {
		return slices.ContainsFunc(e.Text, func(t string) bool { return f.check(e, t) })
	}
	return slices.ContainsFunc(e.values(f.name), func(v any) bool { return f.check(e, v) })
}

// presence matches an absent, empty or existing field.
type presence struct {
	name string
	want bool
}

func (p presence) eval(e *Event) bool { return (len(e.values(p.name)) > 0) == p.want }

type sameAs struct{ name, other string }

func (s sameAs) eval(e *Event) bool {
	for _, a := range e.values(s.name) {
		for _, b := range e.values(s.other) {
			if strings.EqualFold(asText(a), asText(b)) {
				return true
			}
		}
	}
	return false
}

func compileSelection(value any, depth int) (node, error) {
	if depth > maxDepth {
		return nil, errors.New("nested too deeply")
	}
	switch v := value.(type) {
	case map[string]any:
		if len(v) == 0 {
			return nil, errors.New("is empty")
		}
		var all allOf
		for key, val := range v {
			n, err := compileField(key, val)
			if err != nil {
				return nil, err
			}
			all = append(all, n)
		}
		if len(all) == 1 {
			return all[0], nil
		}
		return all, nil
	case []any:
		if len(v) == 0 {
			return nil, errors.New("is empty")
		}
		var out anyOf
		for _, item := range v {
			var n node
			var err error
			if m, isMap := item.(map[string]any); isMap {
				n, err = compileSelection(m, depth+1)
			} else {
				n, err = compileField("", item)
			}
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, nil
	case nil:
		return nil, errors.New("is empty")
	case map[any]any:
		return nil, errOddName
	default:
		return compileField("", v)
	}
}

var errOddName = errors.New("the name of a field must be text, not a number")

func compileField(key string, value any) (node, error) {
	parts := strings.Split(key, "|")
	name, mods := parts[0], parts[1:]
	values, isList := value.([]any)
	if !isList {
		values = []any{value}
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%s has an empty list", key)
	}
	all, negate := false, false
	mods = slices.DeleteFunc(mods, func(m string) bool {
		all, negate = all || m == "all", negate || m == "neq"
		return m == "all" || m == "neq"
	})
	var nodes []node
	for _, v := range values {
		n, err := compileValue(name, mods, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		nodes = append(nodes, n)
	}
	var out node = anyOf(nodes)
	if all {
		out = allOf(nodes)
	}
	if len(nodes) == 1 {
		out = nodes[0]
	}
	if negate {
		out = not{out}
	}
	return out, nil
}

func compileValue(name string, mods []string, value any) (node, error) {
	switch value.(type) {
	case map[string]any:
		return nil, errors.New("a field cannot hold a map")
	case map[any]any:
		return nil, errOddName
	}
	if value == nil {
		if name == "" || len(mods) > 0 {
			return nil, errors.New("null needs a plain field")
		}
		return presence{name, false}, nil
	}
	text := asText(value)
	if len(mods) == 0 && text == "" && name != "" {
		return anyOf{presence{name, false}, field{name, func(_ *Event, v any) bool { return asText(v) == "" }}}, nil
	}
	var shape struct{ prefix, suffix, cased, dash, raw bool }
	texts := []string{text}
	for i, mod := range mods {
		switch mod {
		case "contains":
			shape.prefix, shape.suffix = true, true
		case "startswith":
			shape.suffix = true
		case "endswith":
			shape.prefix = true
		case "cased":
			shape.cased = true
		case "windash":
			shape.dash = true
		case "wide", "utf16le", "utf16", "utf16be":
			if i+1 >= len(mods) || !strings.HasPrefix(mods[i+1], "base64") {
				return nil, fmt.Errorf("modifier %q is supported only before base64", mod)
			}
			texts[0], shape.raw = encode16(texts[0], mod), true
		case "base64":
			texts, shape.cased, shape.raw = []string{base64.StdEncoding.EncodeToString([]byte(texts[0]))}, true, true
		case "base64offset":
			texts, shape.cased, shape.raw = offsets(texts[0]), true, true
		case "exists":
			want, err := strconv.ParseBool(text)
			if err != nil || len(mods) > 1 || name == "" {
				return nil, errors.New("exists needs a field and true or false")
			}
			return presence{name, want}, nil
		case "fieldref":
			if len(mods) > 1 || name == "" {
				return nil, errors.New("fieldref cannot be combined")
			}
			return sameAs{name, text}, nil
		case "cidr":
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, fmt.Errorf("%q is not a network", text)
			}
			prefix = prefix.Masked()
			return field{name, func(_ *Event, v any) bool {
				addr, err := netip.ParseAddr(asText(v))
				return err == nil && prefix.Contains(addr.Unmap())
			}}, nil
		case "lt", "lte", "gt", "gte":
			limit, err := strconv.ParseFloat(text, 64)
			if err != nil {
				return nil, fmt.Errorf("%q is not a number", text)
			}
			return field{name, func(_ *Event, v any) bool {
				n, err := strconv.ParseFloat(asText(v), 64)
				return err == nil && compare(n, mod, limit)
			}}, nil
		case "re":
			flags := ""
			for _, f := range mods[i+1:] {
				if f != "i" && f != "m" && f != "s" {
					return nil, fmt.Errorf("modifier %q cannot follow re", f)
				}
				flags += f
			}
			if flags != "" {
				text = "(?" + flags + ")" + text
			}
			re, err := regexp.Compile(text)
			if err != nil {
				return nil, fmt.Errorf("the expression is not supported here: %w", err)
			}
			return field{name, func(_ *Event, v any) bool { return re.MatchString(asText(v)) }}, nil
		default:
			return nil, fmt.Errorf("modifier %q is not supported", mod)
		}
	}
	if name == "" { // words without a field may stand anywhere in the record
		shape.prefix, shape.suffix = true, true
	}
	if shape.dash {
		if strings.Contains(text, "?") { // one expression, not one for each combination
			texts = []string{optionSign.ReplaceAllString(text, anyDash)}
		} else {
			texts = dashes(text)
		}
	}
	var nodes anyOf
	for _, t := range texts {
		nodes = append(nodes, field{name, newPattern(t, shape.prefix, shape.suffix, shape.cased, shape.raw)})
	}
	if len(nodes) == 1 {
		return nodes[0], nil
	}
	return nodes, nil
}

func compare(n float64, how string, limit float64) bool {
	switch how {
	case "lt":
		return n < limit
	case "lte":
		return n <= limit
	case "gt":
		return n > limit
	case "gte":
		return n >= limit
	}
	return n == limit
}

func encode16(text, how string) string {
	var b []byte
	if how == "utf16" {
		b = append(b, 0xff, 0xfe)
	}
	for _, u := range utf16.Encode([]rune(text)) {
		if how == "utf16be" {
			b = binary.BigEndian.AppendUint16(b, u)
		} else {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
	}
	return string(b)
}

// offsets returns the three ways the text looks inside longer Base64 text.
func offsets(text string) []string {
	var out []string
	for i, start := range []int{0, 2, 3} {
		enc := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + text))
		if (len(text)+i)%3 != 0 {
			enc = enc[:len(enc)-1] // the last character depends on what follows
		}
		out = append(out, enc[min(start, len(enc)):])
	}
	return out
}

// optionSign is where a dash or slash starts an option: before a word and not
// inside one.
var optionSign = regexp.MustCompile(`\B[-/]\b`)

const anyDash = "\x01"

// dashes returns the text with each sign that Windows accepts, in every
// combination for up to three options. Further ones change together.
func dashes(text string) []string {
	at := optionSign.FindAllStringIndex(text, -1)
	out := []string{text}
	free := min(len(at), 3)
	signs := []string{"-", "/", "–", "—", "―"}
	total := 1
	for range free {
		total *= len(signs)
	}
	for n := 0; free > 0 && n < total; n++ {
		var b strings.Builder
		from, rest, sign := 0, n, ""
		for i, span := range at {
			if i < free {
				sign, rest = signs[rest%len(signs)], rest/len(signs)
			}
			b.WriteString(text[from:span[0]] + sign)
			from = span[1]
		}
		if v := b.String() + text[from:]; v != text {
			out = append(out, v)
		}
	}
	return out
}

// newPattern builds the check for one value. "*" stands for any text and "?"
// for one character unless a backslash comes before them.
func newPattern(text string, prefix, suffix, cased, raw bool) func(*Event, any) bool {
	pieces, single := []string{""}, false
	if raw {
		pieces[0] = text
	} else {
		const one = "\x00"
		for i := 0; i < len(text); i++ {
			last := len(pieces) - 1
			switch c := text[i]; {
			case c == '\\' && i+1 < len(text) && strings.IndexByte(`*?\`, text[i+1]) >= 0:
				i++
				pieces[last] += text[i : i+1]
			case c == '*':
				pieces = append(pieces, "")
			case c == anyDash[0]:
				single = true
				pieces[last] += anyDash
			case c == '?':
				single = true
				pieces[last] += one
			default:
				pieces[last] += text[i : i+1]
			}
		}
	}
	if prefix && pieces[0] != "" {
		pieces = append([]string{""}, pieces...)
	}
	if suffix && pieces[len(pieces)-1] != "" {
		pieces = append(pieces, "")
	}
	if !cased {
		for i := range pieces {
			pieces[i] = strings.ToLower(pieces[i])
		}
	}
	if single {
		expr := `(?s)\A`
		for i, p := range pieces {
			if i > 0 {
				expr += ".*"
			}
			expr += strings.NewReplacer("\x00", ".", anyDash, "[-/–—―]").Replace(regexp.QuoteMeta(p))
		}
		re := regexp.MustCompile(expr + `\z`)
		return func(e *Event, v any) bool { return re.MatchString(shown(e, v, cased)) }
	}
	first, last := pieces[0], pieces[len(pieces)-1]
	if len(pieces) == 1 {
		return func(e *Event, v any) bool { return shown(e, v, cased) == first }
	}
	middle := slices.DeleteFunc(slices.Clone(pieces[1:len(pieces)-1]), func(p string) bool { return p == "" })
	return func(e *Event, v any) bool {
		s := shown(e, v, cased)
		if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
			return false
		}
		s = s[len(first) : len(s)-len(last)]
		for _, p := range middle {
			at := strings.Index(s, p)
			if at < 0 {
				return false
			}
			s = s[at+len(p):]
		}
		return true
	}
}

func shown(e *Event, v any, cased bool) string {
	if cased {
		return asText(v)
	}
	return e.folded(asText(v))
}
