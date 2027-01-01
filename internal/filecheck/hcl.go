package filecheck

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reads the native syntax of HCL, in which Terraform files are written. It
// only reads: what the expressions mean is decided in terraform_source.go.

type exprKind uint8

const (
	exprUnknown exprKind = iota // a part that only Terraform works out
	exprNull
	exprText     // a fixed text, number or switch
	exprTemplate // args are the parts
	exprList
	exprObject // args are key, value, key, value
	exprName   // text is the first name, steps the rest
	exprCall   // text is the function
	exprIf     // args are the condition and both values
	exprNot
)

type expr struct {
	kind  exprKind
	line  int
	text  string
	args  []*expr
	steps []step
}

// step is one part of a reference after its first name: .name or [key].
type step struct {
	name string
	key  *expr
}

// hclBody is a file or the inside of a block.
type hclBody struct {
	attributes []hclAttribute
	blocks     []*hclBlock
}

type hclAttribute struct {
	name  string
	line  int
	value *expr
}

type hclBlock struct {
	kind      string
	labels    []string
	line, end int
	body      *hclBody
}

func (b *hclBody) attribute(name string) *expr {
	for _, a := range b.attributes {
		if a.name == name {
			return a.value
		}
	}
	return nil
}

func (b *hclBlock) label(i int) string {
	if i < len(b.labels) {
		return b.labels[i]
	}
	return ""
}

type hclParser struct {
	data  []byte
	pos   int
	line  int
	count int
	depth int
	// across is set inside ( ), [ ] and ${ }, where the end of a line means nothing.
	across bool
}

// parseHCL returns what stands before an error too.
func parseHCL(data []byte) (body *hclBody, count int, err error) {
	p := &hclParser{data: data, line: 1}
	body = &hclBody{}
	err = p.body(body, true)
	return body, p.count, err
}

// parseTemplate reads a text with ${ }, as a string of the JSON form has it.
func parseTemplate(text string, line int) *expr {
	if !strings.Contains(text, "${") && !strings.Contains(text, "%{") {
		return &expr{kind: exprText, line: line, text: text}
	}
	p := &hclParser{data: []byte(text), line: line}
	e, err := p.template(line, false, "")
	if err != nil {
		return &expr{line: line}
	}
	return fixLines(e, line)
}

// fixLines gives each part the line of the text, because \n in JSON is no line.
func fixLines(e *expr, line int) *expr {
	e.line = line
	for _, a := range e.args {
		fixLines(a, line)
	}
	return e
}

func (p *hclParser) fail(format string, a ...any) error {
	return fmt.Errorf("line %d: %s", p.line, fmt.Sprintf(format, a...))
}

func (p *hclParser) enter() error {
	if p.depth++; p.depth > maxDepth {
		return errDeep
	}
	if p.count++; p.count > maxValues {
		return errLarge
	}
	return nil
}

func (p *hclParser) peek() byte {
	if p.pos < len(p.data) {
		return p.data[p.pos]
	}
	return 0
}

func (p *hclParser) has(s string) bool {
	return bytes.HasPrefix(p.data[p.pos:], []byte(s))
}

// take moves over s when it stands here.
func (p *hclParser) take(s string) bool {
	if !p.has(s) {
		return false
	}
	p.pos += len(s)
	return true
}

// space moves over blanks and comments, and over line ends where they mean nothing.
func (p *hclParser) space() error {
	for p.pos < len(p.data) {
		switch c := p.data[p.pos]; {
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '\n' && p.across:
			p.pos++
			p.line++
		case c == '#' || p.has("//"):
			n := bytes.IndexByte(p.data[p.pos:], '\n')
			if n < 0 {
				n = len(p.data) - p.pos
			}
			p.pos += n
		case p.has("/*"):
			n := bytes.Index(p.data[p.pos+2:], []byte("*/"))
			if n < 0 {
				return p.fail("a comment has no end")
			}
			p.line += bytes.Count(p.data[p.pos:p.pos+n+4], []byte{'\n'})
			p.pos += n + 4
		default:
			return nil
		}
	}
	return nil
}

// lines moves over blanks, comments and line ends.
func (p *hclParser) lines() error {
	before := p.across
	p.across = true
	err := p.space()
	p.across = before
	return err
}

func (p *hclParser) name() string {
	start := p.pos
	for p.pos < len(p.data) {
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r != '_' && !unicode.IsLetter(r) && (p.pos == start || r != '-' && !unicode.IsDigit(r)) {
			break
		}
		p.pos += size
	}
	return string(p.data[start:p.pos])
}

func (p *hclParser) body(into *hclBody, top bool) error {
	if err := p.enter(); err != nil {
		return err
	}
	defer func() { p.depth-- }()
	for {
		if err := p.lines(); err != nil {
			return err
		}
		switch {
		case p.pos >= len(p.data) && top:
			return nil
		case p.pos >= len(p.data):
			return p.fail("a block has no end")
		case !top && p.take("}"):
			return nil
		}
		line, name := p.line, p.name()
		if name == "" {
			return p.fail("a name is expected")
		}
		if err := p.space(); err != nil {
			return err
		}
		if p.peek() == '=' && !p.has("==") {
			p.pos++
			value, err := p.expression()
			if err != nil {
				return err
			}
			into.attributes = append(into.attributes, hclAttribute{name, line, value})
			if err := p.space(); err != nil {
				return err
			}
			if p.pos < len(p.data) && p.peek() != '\n' && (top || p.peek() != '}') {
				return p.fail("the line goes on after the value of %s", clip(name, 60))
			}
			continue
		}
		b := &hclBlock{kind: name, line: line, body: &hclBody{}}
		for !p.take("{") {
			if p.count++; p.count > maxValues {
				return errLarge
			}
			label := ""
			if p.peek() == '"' {
				p.pos++
				e, err := p.template(p.line, true, "")
				if err != nil {
					return err
				}
				if e.kind != exprText {
					return p.fail("the name of a block is no fixed text")
				}
				label = e.text
			} else if label = p.name(); label == "" {
				return p.fail("a block or a value is expected after %s", clip(name, 60))
			}
			b.labels = append(b.labels, label)
			if err := p.space(); err != nil {
				return err
			}
		}
		if err := p.body(b.body, false); err != nil {
			return err
		}
		b.end = p.line
		into.blocks = append(into.blocks, b)
	}
}

// expression reads one value. The result of an operator is not worked out.
func (p *hclParser) expression() (*expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	e, err := p.operand()
	if err != nil {
		return nil, err
	}
	for {
		if err := p.space(); err != nil {
			return nil, err
		}
		if !p.operator() {
			break
		}
		if _, err := p.operand(); err != nil {
			return nil, err
		}
		e = &expr{line: e.line}
	}
	if !p.take("?") {
		return e, nil
	}
	a, err := p.expression()
	if err != nil {
		return nil, err
	}
	if err := p.space(); err != nil {
		return nil, err
	}
	if !p.take(":") {
		return nil, p.fail("a : is expected")
	}
	b, err := p.expression()
	if err != nil {
		return nil, err
	}
	return &expr{kind: exprIf, line: e.line, args: []*expr{e, a, b}}, nil
}

func (p *hclParser) operator() bool {
	if p.has("=>") {
		return false
	}
	for _, s := range []string{"==", "!=", "<=", ">=", "&&", "||", "<", ">", "+", "-", "*", "/", "%"} {
		if p.take(s) {
			return true
		}
	}
	return false
}

func (p *hclParser) operand() (*expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if err := p.space(); err != nil {
		return nil, err
	}
	line := p.line
	switch {
	case p.take("!"):
		e, err := p.operand()
		if err != nil {
			return nil, err
		}
		return &expr{kind: exprNot, line: line, args: []*expr{e}}, nil
	case p.take("-"):
		e, err := p.operand()
		if err != nil {
			return nil, err
		}
		if e.kind == exprText && e.text != "" && e.text[0] >= '0' && e.text[0] <= '9' {
			return &expr{kind: exprText, line: line, text: "-" + e.text}, nil
		}
		return &expr{line: line}, nil
	}
	e, err := p.term()
	if err != nil {
		return nil, err
	}
	return p.follow(e)
}

func (p *hclParser) term() (*expr, error) {
	line := p.line
	switch c := p.peek(); {
	case p.pos >= len(p.data):
		return nil, p.fail("a value is expected")
	case c == '"':
		p.pos++
		return p.template(line, true, "")
	case p.has("<<"):
		return p.hereDocument()
	case c >= '0' && c <= '9':
		return &expr{kind: exprText, line: line, text: p.number()}, nil
	case c == '(':
		p.pos++
		e, err := p.inside(")")
		if err != nil {
			return nil, err
		}
		if e == nil {
			return nil, p.fail("a value is expected")
		}
		return e, nil
	case c == '[':
		p.pos++
		return p.list(line)
	case c == '{':
		p.pos++
		return p.object(line)
	}
	name := p.name()
	for name != "" && p.has("::") {
		p.pos += 2
		name += "::" + p.name()
	}
	switch name {
	case "":
		return nil, p.fail("a value is expected")
	case "null":
		return &expr{kind: exprNull, line: line}, nil
	case "true", "false":
		return &expr{kind: exprText, line: line, text: name}, nil
	}
	if p.peek() != '(' {
		return &expr{kind: exprName, line: line, text: name}, nil
	}
	p.pos++
	e := &expr{kind: exprCall, line: line, text: name}
	err := p.items(")", func() error {
		a, err := p.expression()
		if err != nil {
			return err
		}
		e.args = append(e.args, a)
		if err := p.space(); err != nil {
			return err
		}
		if p.take("...") {
			e.kind = exprUnknown // the rest of the arguments comes from a list
		}
		return nil
	})
	return e, err
}

func (p *hclParser) number() string {
	start := p.pos
	digits := func() {
		for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
			p.pos++
		}
	}
	digits()
	if p.peek() == '.' && p.pos+1 < len(p.data) && p.data[p.pos+1] >= '0' && p.data[p.pos+1] <= '9' {
		p.pos++
		digits()
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		p.pos++
		if c := p.peek(); c == '+' || c == '-' {
			p.pos++
		}
		digits()
	}
	return string(p.data[start:p.pos])
}

// inside reads one value up to the closing sign. It is nil when there is none.
func (p *hclParser) inside(closing string) (*expr, error) {
	before := p.across
	p.across = true
	defer func() { p.across = before }()
	if err := p.space(); err != nil {
		return nil, err
	}
	if p.take(closing) {
		return nil, nil
	}
	e, err := p.expression()
	if err != nil {
		return nil, err
	}
	if err := p.space(); err != nil {
		return nil, err
	}
	if !p.take(closing) {
		return nil, p.fail("a %s is expected", closing)
	}
	return e, nil
}

// items calls one for each entry up to the closing sign. Commas stand between them.
func (p *hclParser) items(closing string, one func() error) error {
	before := p.across
	p.across = true
	defer func() { p.across = before }()
	for {
		if err := p.space(); err != nil {
			return err
		}
		if p.take(closing) {
			return nil
		}
		if err := one(); err != nil {
			return err
		}
		if err := p.space(); err != nil {
			return err
		}
		if !p.take(",") && !p.has(closing) {
			return p.fail("a , or a %s is expected", closing)
		}
	}
}

// each reads for ... in, whose result is not worked out. It is false when this is
// no such expression.
func (p *hclParser) each(closing string) (bool, error) {
	pos, line := p.pos, p.line
	if err := p.lines(); err != nil {
		return false, err
	}
	if p.name() != "for" || p.peek() != ' ' && p.peek() != '\t' {
		p.pos, p.line = pos, line
		return false, nil
	}
	before := p.across
	p.across = true
	defer func() { p.across = before }()
	names := 0
	for {
		if err := p.space(); err != nil {
			return true, err
		}
		if p.name() == "" {
			return true, p.fail("a name is expected after for")
		}
		names++
		if err := p.space(); err != nil {
			return true, err
		}
		if names == 2 || !p.take(",") {
			break
		}
	}
	if p.name() != "in" {
		return true, p.fail("in is expected")
	}
	if _, err := p.expression(); err != nil {
		return true, err
	}
	for _, sign := range []string{":", "=>", "if"} {
		if err := p.space(); err != nil {
			return true, err
		}
		if !p.take(sign) {
			if sign == ":" {
				return true, p.fail("a : is expected")
			}
			continue
		}
		if _, err := p.expression(); err != nil {
			return true, err
		}
		if err := p.space(); err != nil {
			return true, err
		}
		p.take("...")
	}
	if err := p.space(); err != nil {
		return true, err
	}
	if !p.take(closing) {
		return true, p.fail("a %s is expected", closing)
	}
	return true, nil
}

func (p *hclParser) list(line int) (*expr, error) {
	if found, err := p.each("]"); found || err != nil {
		return &expr{line: line}, err
	}
	e := &expr{kind: exprList, line: line}
	err := p.items("]", func() error {
		a, err := p.expression()
		e.args = append(e.args, a)
		return err
	})
	return e, err
}

func (p *hclParser) object(line int) (*expr, error) {
	if found, err := p.each("}"); found || err != nil {
		return &expr{line: line}, err
	}
	before := p.across
	p.across = false // the end of a line ends an entry
	defer func() { p.across = before }()
	e := &expr{kind: exprObject, line: line}
	for {
		if err := p.lines(); err != nil {
			return nil, err
		}
		if p.take("}") {
			return e, nil
		}
		bare := p.peek() != '(' // (name) is a reference, and name is a text
		key, err := p.operand()
		if err != nil {
			return nil, err
		}
		if bare && key.kind == exprName && len(key.steps) == 0 {
			key = &expr{kind: exprText, line: key.line, text: key.text}
		}
		if err := p.space(); err != nil {
			return nil, err
		}
		if !p.take("=") && !p.take(":") {
			return nil, p.fail("a = is expected")
		}
		value, err := p.expression()
		if err != nil {
			return nil, err
		}
		e.args = append(e.args, key, value)
		if err := p.space(); err != nil {
			return nil, err
		}
		if !p.take(",") && p.peek() != '\n' && p.peek() != '}' {
			return nil, p.fail("a , or a } is expected")
		}
	}
}

// follow reads the .name and [key] after a value.
func (p *hclParser) follow(e *expr) (*expr, error) {
	for {
		if err := p.space(); err != nil {
			return nil, err
		}
		switch {
		case p.peek() == '.' && !p.has("..."):
			p.pos++
			if err := p.space(); err != nil {
				return nil, err
			}
			s := step{name: p.name()}
			switch c := p.peek(); {
			case s.name != "":
			case p.take("*"):
				e = &expr{line: e.line}
				continue
			case c >= '0' && c <= '9': // the old way to write [0]; .0.1 are two
				start := p.pos
				for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
					p.pos++
				}
				s.key = &expr{kind: exprText, line: p.line, text: string(p.data[start:p.pos])}
			default:
				return nil, p.fail("a name is expected after the dot")
			}
			e = addStep(e, s)
		case p.peek() == '[':
			p.pos++
			if p.take("*]") {
				e = &expr{line: e.line}
				continue
			}
			key, err := p.inside("]")
			if err != nil {
				return nil, err
			}
			if key == nil {
				return nil, p.fail("a value is expected")
			}
			e = addStep(e, step{key: key})
		default:
			return e, nil
		}
		if p.count++; p.count > maxValues {
			return nil, errLarge
		}
	}
}

// addStep keeps the steps of a name only. A step into another value is not followed.
func addStep(e *expr, s step) *expr {
	if e.kind != exprName {
		return &expr{line: e.line}
	}
	e.steps = append(e.steps, s)
	return e
}

// template reads a text with ${ } up to the closing quote, up to the line with the
// end mark of a here-document, or up to the end.
func (p *hclParser) template(line int, quoted bool, mark string) (*expr, error) {
	e := &expr{kind: exprTemplate, line: line}
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			e.args = append(e.args, &expr{kind: exprText, line: p.line, text: text.String()})
			text.Reset()
		}
	}
	done := func() (*expr, error) {
		flush()
		switch {
		case len(e.args) == 0:
			return &expr{kind: exprText, line: line}, nil
		case len(e.args) == 1 && e.args[0].kind == exprText:
			return &expr{kind: exprText, line: line, text: e.args[0].text}, nil
		}
		return e, nil
	}
	lineStart := mark != ""
	for {
		if lineStart {
			end := bytes.IndexByte(p.data[p.pos:], '\n')
			if end < 0 {
				end = len(p.data) - p.pos
			}
			if string(bytes.TrimSpace(p.data[p.pos:p.pos+end])) == mark {
				p.pos += end // the line end itself ends the attribute
				return done()
			}
			lineStart = false
		}
		if p.pos >= len(p.data) {
			if quoted || mark != "" {
				return nil, p.fail("a text has no end")
			}
			return done()
		}
		c := p.data[p.pos]
		switch {
		case quoted && c == '"':
			p.pos++
			return done()
		case quoted && c == '\n':
			return nil, p.fail("a text has no end")
		case quoted && c == '\\':
			r, err := p.escape()
			if err != nil {
				return nil, err
			}
			text.WriteRune(r)
		case p.take("$${"):
			text.WriteString("${")
		case p.take("%%{"):
			text.WriteString("%{")
		case p.take("${"):
			flush()
			trim := p.take("~")
			part, err := p.interpolation()
			if err != nil {
				return nil, err
			}
			if trim || p.data[p.pos-2] == '~' {
				part = &expr{line: part.line} // it also cuts the text beside it
			}
			e.args = append(e.args, part)
		case p.take("%{"):
			flush()
			if err := p.directive(); err != nil {
				return nil, err
			}
			e.args = append(e.args, &expr{line: p.line})
		default:
			if c == '\n' {
				p.line++
				lineStart = mark != ""
			}
			text.WriteByte(c)
			p.pos++
		}
	}
}

// interpolation reads the inside of ${ } with its end.
func (p *hclParser) interpolation() (*expr, error) {
	before := p.across
	p.across = true
	defer func() { p.across = before }()
	e, err := p.expression()
	if err != nil {
		return nil, err
	}
	if err := p.space(); err != nil {
		return nil, err
	}
	if !p.take("~}") && !p.take("}") {
		return nil, p.fail("a } is expected")
	}
	return e, nil
}

// directive reads %{ if x }, %{ for x in y }, %{ else } or %{ end... }.
func (p *hclParser) directive() error {
	if p.count++; p.count > maxValues {
		return errLarge
	}
	before := p.across
	p.across = true
	defer func() { p.across = before }()
	p.take("~")
	for {
		if err := p.space(); err != nil {
			return err
		}
		if p.take("~}") || p.take("}") {
			return nil
		}
		if p.take(",") {
			continue
		}
		if _, err := p.expression(); err != nil {
			return err
		}
	}
}

func (p *hclParser) escape() (rune, error) {
	if p.pos+1 >= len(p.data) {
		return 0, p.fail("a text has no end")
	}
	c := p.data[p.pos+1]
	p.pos += 2
	size := 4
	switch c {
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case '"', '\\':
		return rune(c), nil
	case 'U':
		size = 8
	case 'u':
	default:
		return 0, p.fail("a \\ stands before a sign that it does not go with")
	}
	if p.pos+size > len(p.data) {
		return 0, p.fail("a text has no end")
	}
	n, err := strconv.ParseUint(string(p.data[p.pos:p.pos+size]), 16, 32)
	if err != nil {
		return 0, p.fail("the number of a sign cannot be read")
	}
	p.pos += size
	return rune(min(n, unicode.MaxRune)), nil // #nosec G115 -- it is at most MaxRune
}

// hereDocument reads <<MARK or <<-MARK. The blanks that <<- cuts stay in the text,
// because nothing here depends on them.
func (p *hclParser) hereDocument() (*expr, error) {
	line := p.line
	p.pos += 2
	p.take("-")
	mark := p.name()
	p.take("\r")
	if mark == "" || !p.take("\n") {
		return nil, p.fail("a here-document has no mark")
	}
	p.line++
	before := p.across
	e, err := p.template(line, false, mark)
	p.across = before
	return e, err
}
