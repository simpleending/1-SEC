package filecheck

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reads a Dockerfile by the rules of BuildKit, because a line that is read
// in another way than in the real build hides what follows it.

const (
	maxInstructions = 5000
	maxFilled       = 4096 // what variables may add to one value
	maxNested       = 20   // ${A:-${B:-...}}
)

// instruction is one step of a Dockerfile, with its continued lines joined.
type instruction struct {
	name      string // in capitals
	args      string // without the flags
	flags     []string
	body      string // of the here-documents; a script for RUN, else the files
	line, end int
	stage     int  // -1 before the first FROM
	onbuild   bool // runs in the build of another image
	words     []variable
	settings  []setting
}

// setting is one NAME=value of ENV, ARG or LABEL.
type setting struct {
	name     string
	value    variable
	absent   bool // ARG NAME
	repeated bool // its secret comes from another setting, which is reported
}

type stage struct {
	base, name string // the base with the variables filled in where possible
	known      bool
	from       *instruction
	env        map[string]variable
}

type dockerfile struct {
	ins    []*instruction
	stages []stage
	faulty bool // a part was not read, so nothing can be said about the end
}

type variable struct {
	text  string
	known bool
	told  bool // a secret that was already reported where it is written
}

var (
	directiveRX = regexp.MustCompile(`^#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)
	hereDocRX   = regexp.MustCompile(`^\d*<<(-?)\s*([^<]*)$`)
	commands    = []string{"ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER", "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR"}
)

// fault is a place where a build stops, or where this reading does.
type fault struct {
	line int
	text string
}

// parseDockerfile never fails: an unknown line is kept as an unknown instruction.
func parseDockerfile(lines []string) (out []*instruction, escape byte, faults []fault) {
	escape = '\\'
	top, seen := true, map[string]bool{}
	// more removes the sign that continues a line. Two of them are an escaped sign.
	more := func(line string) (string, bool) {
		short := strings.TrimRight(line, " \t")
		n := len(short) - 1
		if n < 0 || short[n] != escape || n > 0 && short[n-1] == escape {
			return line, false
		}
		return short[:n], true
	}
	comment := func(line string) bool { return strings.HasPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "#") }
	for i := 0; i < len(lines); i++ {
		line := strings.TrimLeftFunc(strings.TrimRight(lines[i], "\r"), unicode.IsSpace)
		if top {
			m := directiveRX.FindStringSubmatch(line)
			if top = m != nil && slices.Contains([]string{"syntax", "escape", "check"}, strings.ToLower(m[1])); top {
				name := strings.ToLower(m[1])
				if seen[name] || name == "escape" && m[2] != "`" && m[2] != `\` {
					faults = append(faults, fault{i + 1, "the directive " + name + " is wrong or given twice"})
				} else if name == "escape" {
					escape = m[2][0]
				}
				seen[name] = true
			}
		}
		if comment(line) {
			continue
		}
		start := i
		line, goesOn := more(line)
		if !goesOn && line == "" {
			continue
		}
		var text strings.Builder
		text.WriteString(line)
		for goesOn && i+1 < len(lines) {
			i++
			// Empty lines and comments do not end a continued line.
			if line = strings.TrimRight(lines[i], "\r"); comment(line) || strings.TrimSpace(line) == "" {
				continue
			}
			line, goesOn = more(line)
			text.WriteString(line)
		}
		in := &instruction{line: start + 1}
		in.name, in.args = command(text.String())
		if in.name == "ONBUILD" {
			in.onbuild = true
			in.name, in.args = command(in.args)
		}
		if (in.name == "RUN" || in.name == "COPY" || in.name == "ADD") && strings.Contains(in.args, "<<") {
			var body strings.Builder
			for _, d := range hereDocs(in.args) {
				closed := false
				for i++; i < len(lines) && !closed; i++ {
					l := strings.TrimRight(lines[i], "\r")
					end := l
					if d.tabs {
						end = strings.TrimLeft(l, "\t")
					}
					if closed = end == d.name; !closed {
						body.WriteString(l + "\n")
					}
				}
				i--
				if !closed {
					faults = append(faults, fault{in.line, fmt.Sprintf("the here-document %q is never closed, so the lines after it are not checked", clip(d.name, 60))})
					break
				}
			}
			in.body = body.String()
		}
		in.flags, in.args = buildFlags(in.args, escape)
		in.end = min(i+1, len(lines))
		out = append(out, in)
	}
	return out, escape, faults
}

// command splits the first word off.
func command(line string) (name, args string) {
	line = strings.TrimSpace(line)
	i := strings.IndexAny(line, "\t\v\f\r ")
	if i < 0 {
		return strings.ToUpper(line), ""
	}
	return strings.ToUpper(line[:i]), strings.TrimSpace(line[i:])
}

// buildFlags takes the words with -- from the start.
func buildFlags(args string, escape byte) (flags []string, rest string) {
	for strings.HasPrefix(args, "--") {
		end, ok := wordEnd(args, escape)
		if !ok {
			end = len(args)
		}
		flag := (&filler{escape: escape}).plain(args[:end])
		args = strings.TrimSpace(args[end:])
		if flag == "--" {
			break
		}
		flags = append(flags, flag)
	}
	return flags, args
}

// wordEnd finds the blank after the first word of s. It is false when a quote or a
// brace stays open.
func wordEnd(s string, escape byte) (int, bool) {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case unicode.IsSpace(r):
			return i, true
		case s[i] == escape && i+1 < len(s):
			_, next := utf8.DecodeRuneInString(s[i+1:])
			size += next
		case r == '\'' || r == '"':
			n, ok := quoteEnd(s[i:], escape)
			if !ok {
				return 0, false
			}
			size = n
		case strings.HasPrefix(s[i:], "${"):
			n, ok := braceEnd(s[i:], escape)
			if !ok {
				return 0, false
			}
			size = n
		}
		i += size
	}
	return len(s), true
}

// quoteEnd returns the length of the quoted text that s starts with.
func quoteEnd(s string, escape byte) (int, bool) {
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == s[0]:
			return i + 1, true
		case s[0] == '"' && s[i] == escape:
			i++
		}
	}
	return 0, false
}

// braceEnd returns the length of the ${...} that s starts with. It is false for a form
// that BuildKit refuses, such as ${A:0:3}.
func braceEnd(s string, escape byte) (int, bool) {
	name := leadingName(s[2:])
	i := 2 + len(name)
	if name == "" || i >= len(s) {
		return 0, false
	}
	switch op := strings.TrimPrefix(s[i:], ":"); {
	case s[i] == '}':
		return i + 1, true
	case op == "" || !strings.ContainsRune("+-?", rune(op[0])) && (s[i] == ':' || !strings.ContainsRune("#%/", rune(op[0]))):
		return 0, false
	}
	for depth := 1; i < len(s); i++ {
		switch {
		case s[i] == escape:
			i++
		case s[i] == '\'' || s[i] == '"':
			n, ok := quoteEnd(s[i:], escape)
			if !ok {
				return 0, false
			}
			i += n - 1
		case strings.HasPrefix(s[i:], "${"):
			depth++
			i++
		case s[i] == '}':
			if depth--; depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// leadingName is the name of a variable that s starts with.
func leadingName(s string) string {
	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= 'a' && s[n] <= 'z' || s[n] >= 'A' && s[n] <= 'Z' || s[n] >= '0' && s[n] <= '9') {
		n++
	}
	switch {
	case n == 0 && s != "" && strings.IndexByte("@*#?-$!", s[0]) >= 0:
		n = 1
	case n > 0 && s[0] >= '0' && s[0] <= '9':
		n -= len(strings.TrimLeft(s[:n], "0123456789"))
	}
	return s[:n]
}

type hereDoc struct {
	name string
	tabs bool // tabs at the start of the closing line do not count
}

// hereDocs finds the words that start a here-document. A << in quotes, in $((1<<2)) or
// in <<< starts none. This always uses the backslash, also with another escape sign.
func hereDocs(args string) (out []hereDoc) {
	rest := args
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimSpace(rest) {
		end, ok := wordEnd(rest, '\\')
		if !ok {
			return nil // an open quote: BuildKit then looks for none
		}
		word := rest[:end]
		if digits := strings.TrimLeft(word, "0123456789"); digits == "<<" { // a blank may follow
			next := strings.TrimLeft(rest[end:], " \t")
			n, ok := wordEnd(next, '\\')
			if !ok {
				return nil
			}
			word, end = word+next[:n], len(rest)-len(next)+n
		}
		rest = rest[end:]
		if m := hereDocRX.FindStringSubmatch(word); m != nil && m[2] != "" {
			if name := (&filler{escape: '\\'}).plain(m[2]); name != "" {
				out = append(out, hereDoc{name, m[1] == "-"})
			}
		}
	}
	return out
}

// blankWords splits at blanks that are in no quotes.
func blankWords(s string, escape byte) (out []string) {
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		end, ok := wordEnd(s, escape)
		if !ok {
			end = len(s)
		}
		out, s = append(out, s[:end]), s[end:]
	}
	return out
}

// filler puts variables in. The value written in the file counts, as in a plain
// docker build. With no lookup only quotes and escapes go.
type filler struct {
	escape byte
	lookup func(name string) (variable, bool)
	added  int
	depth  int
	open   bool // a variable has no known value
	told   bool
}

func (f *filler) plain(s string) string {
	var out strings.Builder
	f.fill(&out, s)
	return out.String()
}

func (f *filler) value(s string) variable {
	text := f.plain(s)
	return variable{text, !f.open, f.told}
}

func (f *filler) fill(out *strings.Builder, s string) {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				out.WriteByte(c)
			}
		case c == f.escape:
			if i++; i >= len(s) {
				return
			}
			if quote == '"' && s[i] != '"' && s[i] != '$' && s[i] != f.escape {
				out.WriteByte(c)
			}
			out.WriteByte(s[i])
		case c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == '$' && f.lookup != nil:
			i += f.variable(out, s[i:]) - 1
		default:
			out.WriteByte(c)
		}
	}
}

// variable puts in the variable that s starts with and returns its length.
func (f *filler) variable(out *strings.Builder, s string) int {
	name, n, op, word := leadingName(s[1:]), 0, "", ""
	if strings.HasPrefix(s, "${") {
		var ok bool
		if n, ok = braceEnd(s, f.escape); !ok {
			f.open = true // the build stops here
			out.WriteString(s)
			return len(s)
		}
		name = leadingName(s[2:])
		op = s[2+len(name) : n-1]
		if op != "" {
			k := 1
			if op[0] == ':' {
				k = 2
			}
			op, word = op[:k], op[k:]
		}
	} else if n = 1 + len(name); name == "" {
		out.WriteByte('$')
		return 1
	}
	v, set := f.lookup(name)
	if set && !v.known && v.text == "" && strings.HasSuffix(op, "-") {
		set = false // ARG without a value: a plain build takes the default
	}
	empty := !set || v.known && v.text == "" && strings.HasPrefix(op, ":")
	switch {
	case f.depth >= maxNested || f.added > maxFilled:
		f.open = true
	case op != "" && strings.ContainsAny(op, "#%/"), !set && !strings.ContainsAny(op, "+-"), set && !v.known && !(op == "+"):
		f.open = true
		out.WriteString(s[:n])
	case strings.HasSuffix(op, "+") && empty:
	case strings.HasSuffix(op, "+"), strings.HasSuffix(op, "-") && empty:
		f.depth++
		f.fill(out, word)
		f.depth--
	case len(v.text) > maxFilled:
		f.open = true
	default:
		f.added += len(v.text)
		f.told = f.told || v.told
		out.WriteString(v.text)
	}
	return n
}

// readSettings reads NAME=value words, and the old form "NAME the value".
func (in *instruction) readSettings(escape byte, value func(string) variable) {
	list := blankWords(in.args, escape)
	if len(list) == 0 {
		return
	}
	if in.name != "ARG" && !strings.Contains(list[0], "=") {
		in.settings = []setting{{name: list[0], value: value(strings.TrimSpace(in.args[len(list[0]):]))}}
		return
	}
	for _, w := range list {
		name, text, ok := strings.Cut(w, "=")
		one := setting{name: (&filler{escape: escape}).plain(name), absent: !ok}
		if ok {
			one.value = value(text)
		}
		one.repeated = one.value.told
		one.value.told = one.repeated || writtenSecret(one.name, one.value.text) == yes
		in.settings = append(in.settings, one)
	}
}

// readWords fills in the words of COPY, ADD and EXPOSE. Both forms are possible.
func (in *instruction) readWords(value func(string) variable) {
	var list []string
	if !strings.HasPrefix(in.args, "[") || json.Unmarshal([]byte(in.args), &list) != nil {
		list = strings.Fields(in.args)
	}
	for _, w := range list {
		in.words = append(in.words, value(w))
	}
}

// read fills in the variables and finds the stages.
func (d *dockerfile) read(escape byte) {
	global, args, env := map[string]variable{}, map[string]variable{}, map[string]variable{}
	from := func(maps ...map[string]variable) func(string) variable {
		return func(s string) variable {
			f := &filler{escape: escape, lookup: func(name string) (variable, bool) {
				for _, m := range maps {
					if v, ok := m[name]; ok {
						return v, true
					}
				}
				return variable{}, false
			}}
			return f.value(s)
		}
	}
	for _, in := range d.ins {
		in.stage = len(d.stages) - 1
		value := from(env, args)
		if in.onbuild {
			value = from() // the variables are those of the other build
		}
		switch in.name {
		case "FROM":
			w := strings.Fields(in.args)
			if len(w) == 0 || in.onbuild {
				in.name = "" // broken; no check looks at it
				continue
			}
			base := from(global)(w[0])
			st := stage{from: in, base: base.text, known: base.known, env: map[string]variable{}}
			if len(w) >= 3 && strings.EqualFold(w[1], "AS") {
				st.name = strings.ToLower(w[2])
			}
			if n := d.stageOf(st.base, len(d.stages)); n >= 0 {
				for name, v := range d.stages[n].env {
					st.env[name] = v
				}
			}
			d.stages = append(d.stages, st)
			in.stage = len(d.stages) - 1
			args, env = map[string]variable{}, st.env
		case "ARG":
			if in.stage < 0 {
				value = from(args)
			}
			in.readSettings(escape, value)
			if in.onbuild {
				continue
			}
			for _, one := range in.settings {
				if g, ok := global[one.name]; ok && one.absent && in.stage >= 0 {
					one.value = g
				}
				if in.stage < 0 {
					global[one.name] = one.value
				}
				args[one.name] = one.value
			}
		case "ENV", "LABEL":
			in.readSettings(escape, value)
			if in.name == "ENV" && !in.onbuild && in.stage >= 0 {
				for _, one := range in.settings {
					env[one.name] = one.value
				}
			}
		case "USER":
			in.words = []variable{value(in.args)}
		case "COPY", "ADD", "EXPOSE":
			in.readWords(value)
			for i, f := range in.flags {
				in.flags[i] = value(f).text
			}
		}
	}
}

// stageOf finds the earlier stage that a base image names.
func (d *dockerfile) stageOf(base string, before int) int {
	for n := before - 1; n >= 0; n-- {
		if d.stages[n].name != "" && d.stages[n].name == strings.ToLower(base) {
			return n
		}
	}
	return -1
}

func (s *scan) dockerfile(src *source, certain bool) bool {
	d := &dockerfile{}
	var escape byte
	var faults []fault
	d.ins, escape, faults = parseDockerfile(src.lines)
	if len(d.ins) > maxInstructions {
		s.note(src.name, 0, true, "not read: more than %d instructions", maxInstructions)
		return true
	}
	d.read(escape)
	if len(d.stages) == 0 {
		if certain {
			s.note(src.name, 0, true, "not read: there is no FROM line")
		}
		return certain
	}
	s.read("dockerfile", src)
	d.faulty = len(faults) > 0
	for _, f := range faults {
		s.note(src.name, f.line, true, "%s", f.text)
	}
	d.strange(s, src, certain)
	src.readSkips(0, len(src.lines))
	at := 0
	slices.SortStableFunc(src.skips, func(a, b skip) int { return a.at - b.at })
	for i := range src.skips { // a skip belongs to one instruction
		k := &src.skips[i]
		for at < len(d.ins)-1 && d.ins[at].end < k.at {
			at++
		}
		if in := d.ins[at]; k.at >= in.line && k.at <= in.end {
			k.at = in.line
		}
	}
	for _, in := range d.ins {
		v := &value{line: in.line, end: in.end}
		name := in.name
		if in.onbuild {
			name = "ONBUILD " + name
		}
		s.run(&target{level: "instruction", kind: in.name, name: name, v: v, block: v, src: src, ins: in, docker: d})
	}
	from := d.stages[len(d.stages)-1].from
	v := &value{line: from.line, end: from.end}
	s.run(&target{level: "image", name: "the final image", v: v, block: v, src: src, ins: from, docker: d})
	s.checkSkips(src)
	return true
}

// strange names the lines that no check understands.
func (d *dockerfile) strange(s *scan, src *source, certain bool) {
	first, n := (*instruction)(nil), 0
	for _, in := range d.ins {
		if in.name != "" && !slices.Contains(commands, in.name) {
			if n++; first == nil {
				first = in
			}
		}
	}
	d.faulty = d.faulty || n > 0
	switch {
	case n == 0:
	case slices.ContainsFunc(src.lines, func(l string) bool { return strings.Contains(l, "{{") || strings.Contains(l, "{%") }):
		s.note(src.name, first.line, false, "this is a template. %d of its lines are no instructions, and what they add is not checked", n)
	default:
		s.note(src.name, first.line, certain, "%d line(s) start with no instruction that is known here, the first with %q, so they are not checked", n, clip(first.name, 40))
	}
}

// script is what a RUN line gives to the shell. The JSON form has no shell, but it
// can start one. An "or" is no pipe.
func (in *instruction) script() string {
	text := in.args
	if strings.HasPrefix(text, "[") {
		var list []string
		if json.Unmarshal([]byte(text), &list) == nil {
			text = strings.Join(list, " ")
		}
	}
	if in.name == "RUN" && in.body != "" {
		body := strings.ReplaceAll(in.body, "\\\n", "")
		text += "\n" + strings.ReplaceAll(openEndRX.ReplaceAllString(body, "$1 "), "\n", " ;\n")
	}
	return strings.ReplaceAll(text, "||", ";")
}

// A command goes on in the next line after these signs.
var openEndRX = regexp.MustCompile(`(\||&&)[ \t]*\n`)

// lastPart is the name of the file in a path.
func lastPart(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }
