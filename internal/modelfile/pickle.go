package modelfile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

// A pickle is a small program: its instructions put values on a stack, name
// Python functions and call them. This file follows the stack far enough to
// know which functions are named and called. It calls nothing.

type kind uint8

const (
	other    kind = iota
	mark          // start of a list of arguments
	number        // n
	text          // text, and name when it was cut
	tuple         // items
	dict          // items: key, value, key, value
	imported      // text is the module, name the function or class
	made          // what a call returned; text is the full name of what was called
)

type value struct {
	kind  kind
	n     int64
	text  string
	name  string
	items []value
}

func (v value) full() string {
	if v.kind == imported {
		return v.text + "." + v.name
	}
	return v.text
}

const (
	maxStack    = 2_000_000
	maxMemo     = 4_000_000
	keepText    = 4 << 10  // of one text
	keepAllText = 64 << 20 // of all texts of one pickle
	keepItems   = 32       // of one tuple or dictionary
	maxPickles  = 10_000   // one after the other in a file
)

// The number that starts a PyTorch file of the time before zip archives.
const torchMagic = "\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19"

type machine struct {
	s     *scan
	src   *source
	where string
	stack []value
	memo  map[int64]value
	kept  int
	calls int // names and calls seen
}

// readPickles reads pickles that stand one after the other.
func (s *scan) readPickles(src *source, where string) {
	torch := false
	for count := 1; ; count++ {
		result, _, err := s.pickle(src, where)
		if err != nil {
			s.failed(where, err)
			return
		}
		if count == 1 && result.kind == number && result.text == torchMagic {
			torch = true
			if s.depth == 1 {
				s.report.Format = "pytorch (before 1.6)"
			}
		}
		// Magic number, version, system, model, list of weights. Then only weights.
		if torch && count == 5 {
			return
		}
		next := src.peek(2)
		if len(next) < 2 || next[0] != 0x80 || next[1] > 5 {
			if torch {
				s.failed(where, io.ErrUnexpectedEOF)
			} else if len(next) > 0 {
				s.add(Note, KindExtra, where, fmt.Sprintf("more bytes follow after the pickle ends at byte %d; loaders do not read them", src.pos))
			}
			return
		}
		if count == maxPickles {
			s.failed(where, errLimit)
			return
		}
	}
}

// readTextPickle tries the oldest form, which has no mark at its start and looks
// like text. It is true when the file is such a pickle. Nothing is reported for
// a text that only starts like one.
func (s *scan) readTextPickle(src *source, where, name string) bool {
	first := src.peek(1)
	if len(first) == 0 || !strings.ContainsRune("(c])}FILSVNJKMTUXGB", rune(first[0])) {
		return false
	}
	said := formatOfName(name)
	named := said == "pickle" || said == "pytorch"
	try := newScan("", 0, s.limits)
	try.depth, try.cut = s.depth, s.cut
	_, m, err := try.pickle(src, where)
	if err != nil {
		try.failed(where, err)
	}
	s.limits = try.limits
	if !named && (err != nil || m.calls == 0 && !src.done()) && try.report.Worst() < Danger {
		return false
	}
	for _, f := range try.report.Findings {
		s.add(f.Level, f.Kind, f.Where, f.What)
	}
	maps.Copy(s.unknown, try.unknown)
	return true
}

func (s *scan) pickle(src *source, where string) (value, *machine, error) {
	m := &machine{s: s, src: src, where: where, memo: map[int64]value{}}
	result, err := m.run()
	return result, m, err
}

func (m *machine) push(v value) { m.stack = append(m.stack, v) }

// pop is lenient. A real loader would stop where the stack is empty, and
// reading on can only show more.
func (m *machine) pop() value {
	if len(m.stack) == 0 {
		return value{}
	}
	v := m.stack[len(m.stack)-1]
	m.stack = m.stack[:len(m.stack)-1]
	return v
}

func (m *machine) top() *value {
	if len(m.stack) == 0 {
		m.push(value{})
	}
	return &m.stack[len(m.stack)-1]
}

// toMark takes everything above the last mark. The result is valid until the
// next push.
func (m *machine) toMark() []value {
	for i := len(m.stack) - 1; i >= 0; i-- {
		if m.stack[i].kind == mark {
			items := m.stack[i+1:]
			m.stack = m.stack[:i]
			return items
		}
	}
	return nil
}

func keep(items []value) []value {
	return append([]value(nil), items[:min(len(items), keepItems)]...)
}

func (m *machine) textOf(n int64) error {
	limit := int64(keepText)
	if m.kept > keepAllText {
		limit = 0
	}
	content, err := m.src.text(n, limit)
	m.kept += len(content)
	v := value{kind: text, text: content}
	if n > limit {
		v.name = "cut"
	}
	m.push(v)
	return err
}

// raw steps over bytes. A tensor that was pickled with plain pickle holds a
// whole PyTorch file in there, which is opened too.
func (m *machine) raw(n int64) error {
	nested := false
	for i := len(m.stack) - 1; i >= 0 && i >= len(m.stack)-3; i-- {
		nested = nested || m.stack[i].kind == imported && m.stack[i].full() == "torch.storage._load_from_bytes"
	}
	if !nested {
		return m.textOf(n)
	}
	m.push(value{kind: text, name: "cut"})
	part, err := m.src.part(n)
	if errors.Is(err, errLimit) {
		m.s.add(NotRead, KindNotRead, m.where, "a PyTorch file inside the pickle is too large to read here")
		return nil
	}
	if err != nil {
		return err
	}
	m.s.read(part, inside(m.where, "packed tensor"), "")
	return nil
}

func inside(where, name string) string {
	if where == "" {
		return name
	}
	return where + " > " + name
}

func (m *machine) remember(at int64) error {
	if len(m.memo) >= maxMemo {
		return errLimit
	}
	m.memo[at] = *m.top()
	return nil
}

var little = binary.LittleEndian

func (m *machine) run() (value, error) {
	src := m.src
	for {
		if m.s.limits.Steps--; m.s.limits.Steps < 0 || len(m.stack) > maxStack {
			return value{}, errLimit
		}
		start := src.pos
		op, err := src.byte()
		if err != nil {
			return value{}, err
		}
		size := func(n int) int64 {
			if err != nil {
				return 0
			}
			var u uint64
			u, err = src.uint(little, n)
			if u > math.MaxInt64 {
				u = math.MaxInt64
			}
			return int64(u)
		}
		line := func() string {
			if err != nil {
				return ""
			}
			var l string
			l, err = src.line()
			return l
		}
		switch op {
		case 0x80: // PROTO
			if version := size(1); err == nil && version > 5 {
				err = atByte(start, "pickle version %d does not exist", version)
			}
		case 0x95: // FRAME
			size(8)
		case '.': // STOP
			return m.pop(), nil
		case '(':
			m.push(value{kind: mark})
		case '0':
			m.pop()
		case '1':
			m.toMark()
		case '2':
			m.push(*m.top())

		// Numbers and texts
		case 'K':
			m.push(value{kind: number, n: size(1)})
		case 'M':
			m.push(value{kind: number, n: size(2)})
		case 'J':
			m.push(value{kind: number, n: int64(int32(size(4)))})
		case 'I', 'L':
			l := strings.TrimSuffix(strings.TrimSpace(line()), "L")
			n, bad := strconv.ParseInt(l, 10, 64)
			if bad != nil && !errors.Is(bad, strconv.ErrRange) && err == nil {
				err = atByte(start, "a number that is none")
			}
			m.push(value{kind: number, n: n})
		case 'F':
			if _, bad := strconv.ParseFloat(strings.TrimSpace(line()), 64); bad != nil && !errors.Is(bad, strconv.ErrRange) && err == nil {
				err = atByte(start, "a number that is none")
			}
			m.push(value{})
		case 'G':
			size(8)
			m.push(value{})
		case 0x8a, 0x8b: // LONG1, LONG4
			n := size(map[byte]int{0x8a: 1, 0x8b: 4}[op])
			var b string
			if err == nil {
				b, err = src.text(n, 16)
			}
			v := value{kind: number, text: b}
			if n <= 8 {
				v.text = ""
				for i := len(b) - 1; i >= 0; i-- {
					v.n = v.n<<8 | int64(b[i])
				}
				if err == nil && n > 0 && n < 8 && b[n-1] >= 0x80 {
					v.n -= 1 << (8 * n)
				}
			}
			m.push(v)
		case 'N', 0x88, 0x89:
			m.push(value{})
		case 'S':
			l := strings.TrimSpace(line())
			if err == nil && (len(l) < 2 || l[0] != '\'' && l[0] != '"' || l[len(l)-1] != l[0]) {
				err = atByte(start, "a text without quotation marks")
				break
			}
			if err == nil {
				m.push(value{kind: text, text: unescape(l[1 : len(l)-1])})
			}
		case 'V':
			m.push(value{kind: text, text: unescape(line())})
		case 'U', 0x8c, 'C':
			if n := size(1); err == nil {
				err = m.raw(n)
			}
		case 'T', 'X', 'B':
			if n := size(4); err == nil {
				err = m.raw(n)
			}
		case 0x8d, 0x8e, 0x96:
			if n := size(8); err == nil {
				err = m.raw(n)
			}
		case 0x97: // NEXT_BUFFER: the bytes come from outside the file
			m.push(value{})
		case 0x98:

		// Containers
		case ')':
			m.push(value{kind: tuple})
		case 't':
			m.push(value{kind: tuple, items: keep(m.toMark())})
		case 0x85, 0x86, 0x87:
			n := min(int(op-0x84), len(m.stack))
			items := keep(m.stack[len(m.stack)-n:])
			m.stack = m.stack[:len(m.stack)-n]
			m.push(value{kind: tuple, items: items})
		case ']', 0x8f:
			m.push(value{})
		case 'l', 0x91:
			m.toMark()
			m.push(value{})
		case '}':
			m.push(value{kind: dict})
		case 'd':
			m.push(value{kind: dict, items: keep(m.toMark())})
		case 'a':
			m.pop()
		case 'e', 0x90:
			m.toMark()
		case 's':
			v, k := m.pop(), m.pop()
			m.fill([]value{k, v})
		case 'u':
			m.fill(m.toMark())

		// Memory
		case 'p':
			at, bad := strconv.ParseInt(strings.TrimSpace(line()), 10, 64)
			if err == nil && bad != nil {
				err = atByte(start, "a place that is no number")
			}
			if err == nil {
				err = m.remember(at)
			}
		case 'q':
			if at := size(1); err == nil {
				err = m.remember(at)
			}
		case 'r':
			if at := size(4); err == nil {
				err = m.remember(at)
			}
		case 0x94:
			err = m.remember(int64(len(m.memo)))
		case 'g':
			at, _ := strconv.ParseInt(strings.TrimSpace(line()), 10, 64)
			m.push(m.memo[at])
		case 'h':
			m.push(m.memo[size(1)])
		case 'j':
			m.push(m.memo[size(4)])

		// Names and calls
		case 'P':
			line()
			m.push(value{})
		case 'Q':
			m.pop()
			m.push(value{})
		case 'c':
			module, name := line(), line()
			if err == nil && !isName(module, name) {
				err = atByte(start, "the name of a function that is none")
			}
			if err == nil {
				m.push(m.name(module, name))
			}
		case 0x93: // STACK_GLOBAL
			name, module := m.pop(), m.pop()
			if name.kind != text || module.kind != text || name.name != "" || module.name != "" {
				m.s.add(Review, KindUnknown, m.where, "it names a program part in a way that could not be followed")
				m.push(value{kind: made, text: "a name that could not be followed"})
				break
			}
			m.push(m.name(module.text, name.text))
		case 'i': // INST
			module, name := line(), line()
			args := value{kind: tuple, items: keep(m.toMark())}
			if err == nil && !isName(module, name) {
				err = atByte(start, "the name of a function that is none")
			}
			if err == nil {
				m.push(m.call(m.name(module, name), args))
			}
		case 'o': // OBJ
			items := m.toMark()
			if len(items) == 0 {
				m.push(value{})
				break
			}
			m.push(m.call(items[0], value{kind: tuple, items: keep(items[1:])}))
		case 'R', 0x81: // REDUCE, NEWOBJ
			args := m.pop()
			m.push(m.call(m.pop(), args))
		case 0x92: // NEWOBJ_EX
			m.pop()
			args := m.pop()
			m.push(m.call(m.pop(), args))
		case 0x82, 0x83, 0x84:
			size(map[byte]int{0x82: 1, 0x83: 2, 0x84: 4}[op])
			m.s.add(Review, KindUnknown, m.where, "it names a program part by a number that only the other computer knows")
			m.push(value{kind: made, text: "a part named by a number"})
		case 'b':
			state := m.pop()
			err = m.build(state)
		default:
			err = atByte(start, "instruction 0x%02x does not exist", op)
		}
		if err != nil {
			return value{}, err
		}
	}
}

// fill puts keys and values into the dictionary on top of the stack.
func (m *machine) fill(pairs []value) {
	// The pairs lie above the top of the stack, so they are copied first.
	pairs = keep(pairs)
	if d := m.top(); d.kind == dict && len(d.items) < keepItems {
		d.items = append(d.items[:len(d.items):len(d.items)], pairs...)
	}
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	if out, err := strconv.Unquote(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`); err == nil {
		return out
	}
	return s
}

func isName(names ...string) bool {
	for _, name := range names {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool {
			return r != '_' && r != '.' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			return false
		}
	}
	return true
}

// name judges a function or class that the pickle asks for.
func (m *machine) name(module, name string) value {
	m.calls++
	module = modernName(module, name)
	v := value{kind: imported, text: module, name: name}
	level, why := judgeImport(module, name)
	switch level {
	case Danger:
		m.s.add(Danger, KindCode, m.where, fmt.Sprintf("it uses %s, which %s", printable(v.full()), why))
	case Review:
		if why != "" {
			m.s.add(Review, KindCode, m.where, fmt.Sprintf("it uses %s, which %s", printable(v.full()), why))
		} else if len(m.s.unknown) < 1000 {
			m.s.unknown[printable(v.full())] = true
		}
	}
	return v
}

// call follows what a call returns when that is another function.
func (m *machine) call(what, args value) value {
	m.calls++
	full := what.full()
	switch what.kind {
	case imported:
		if level, _ := judgeImport(what.text, what.name); level == Danger {
			m.s.add(Danger, KindCode, m.where, "opening it calls "+printable(full)+shown(args))
		}
		switch full {
		case "builtins.getattr":
			if len(args.items) >= 2 && args.items[1].kind == text {
				return m.attribute(args.items[0], args.items[1].text)
			}
			m.s.add(Review, KindUnknown, m.where, "it looks up a function in a way that could not be followed")
		case "numpy.core._ufunc_reconstruct", "numpy._core._ufunc_reconstruct":
			if len(args.items) >= 2 && args.items[0].kind == text && args.items[1].kind == text {
				return m.name(args.items[0].text, args.items[1].text)
			}
			m.s.add(Review, KindUnknown, m.where, "it looks up a function in a way that could not be followed")
		}
	case made:
		// Code from the file itself, called while the file is opened.
		if carriesCode(what.text) {
			m.s.add(Danger, KindCode, m.where, "opening it runs Python code that the file brings along")
		} else {
			m.s.add(Review, KindUnknown, m.where, "opening it calls something that "+printable(what.text)+" returned")
		}
	}
	v := value{kind: made, text: full}
	if full == "numpy.dtype" {
		v.items = []value{args, {}}
	}
	return v
}

func (m *machine) attribute(of value, name string) value {
	if of.kind == imported {
		return m.name(of.text, of.name+"."+name)
	}
	if level, why := judgeImport("", name); level == Danger {
		m.s.add(Danger, KindCode, m.where, fmt.Sprintf("it uses %s of an object, which %s", printable(name), why))
	} else {
		m.s.add(Review, KindUnknown, m.where, "it looks up "+printable(name)+" in an object that could not be followed")
	}
	return value{kind: made, text: name}
}

// build gives an object its contents.
func (m *machine) build(state value) error {
	object := m.top()
	switch {
	case object.kind == imported:
		m.s.add(Review, KindCode, m.where, "opening it changes "+printable(object.full())+" in the running program")
	case object.text == "numpy.dtype" && len(object.items) == 2:
		object.items[1] = state // also seen through the memory of the pickle
	case strings.HasPrefix(object.text, "joblib.numpy_pickle") && strings.HasSuffix(object.text, ".NumpyArrayWrapper"):
		return m.joblibArray(state)
	}
	return nil
}

// joblibArray steps over the numbers that joblib writes into the middle of a
// pickle, right after the description of the array.
func (m *machine) joblibArray(state value) error {
	fields := map[string]value{}
	for i := 0; i+1 < len(state.items); i += 2 {
		fields[state.items[i].text] = state.items[i+1]
	}
	size, objects, ok := dtypeSize(fields["dtype"])
	if fields["shape"].kind != tuple || !ok {
		return fmt.Errorf("an array of unknown size at byte %d: %w", m.src.pos, errNotRead)
	}
	if objects {
		_, _, err := m.s.pickle(m.src, m.where)
		return err
	}
	for _, n := range fields["shape"].items {
		if n.kind != number || n.n < 0 || n.n > 0 && size > math.MaxInt64/n.n {
			return atByte(m.src.pos, "an array with an impossible shape")
		}
		size *= n.n
	}
	if _, aligned := fields["numpy_array_alignment_bytes"]; aligned {
		pad, err := m.src.byte()
		if err == nil {
			err = m.src.skip(int64(pad))
		}
		if err != nil {
			return err
		}
	}
	return m.src.skip(size)
}

// dtypeSize gives the bytes of one element, and whether the elements are Python
// objects, which are pickles again.
func dtypeSize(v value) (size int64, objects, ok bool) {
	if v.text != "numpy.dtype" || len(v.items) != 2 || len(v.items[0].items) == 0 {
		return 0, false, false
	}
	code := strings.TrimLeft(v.items[0].items[0].text, "<>|=")
	if code == "" {
		return 0, false, false
	}
	size, err := strconv.ParseInt(code[1:], 10, 32)
	if err != nil {
		return 0, false, false
	}
	if code[0] == 'U' {
		size *= 4
	}
	objects = code[0] == 'O'
	// A record says in its last field whether it holds objects.
	if state := v.items[1].items; code[0] == 'V' && len(state) > 0 {
		objects = state[len(state)-1].n&1 != 0
	}
	return size, objects, true
}

// shown writes the first text of a call, without passwords and not too long.
func shown(args value) string {
	for _, a := range args.items {
		if a.kind == text && a.text != "" {
			return fmt.Sprintf("(%q)", short(core.RedactCommandLine(short(printable(a.text), 400)), 120))
		}
	}
	return ""
}

func short(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

// printable keeps a name from the file from writing to the terminal.
func printable(s string) string {
	return short(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if !strconv.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?")), 200)
}
