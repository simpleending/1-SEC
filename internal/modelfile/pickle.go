package modelfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/big"
	"slices"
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
	kind kind
	cut  bool // a text of which only the start was kept
	n    int64
	text string
	name string
	in   *contents
}

// contents are shared by all names of one object, because a pickle can change a
// dictionary through its memory.
type contents struct {
	items []value
	cut   bool // there were more
}

func (v value) items() []value {
	if v.in == nil {
		return nil
	}
	return v.in.items
}

// whole is false when a part of a tuple or dictionary was left out.
func (v value) whole() bool { return v.in == nil || !v.in.cut }

func (v value) full() string {
	if v.kind == imported {
		return v.text + "." + v.name
	}
	return v.text
}

const (
	keepText   = 4 << 10 // of one text
	keepShort  = 256     // of one text, when many were kept: a name is not longer
	keepItems  = 64      // of one tuple or dictionary
	maxPickles = 10_000  // one after the other in a file
)

// The number that starts a PyTorch file of the time before zip archives, as
// bytes and as a text.
const (
	torchMagic     = "\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19"
	torchMagicText = "119547037146038801333356"
)

// starters are the instructions of Python. 0x80 to 0x98 come on top.
const starters = "(.012FGIJKLMNPQRSTUVXBC]abcdeghijloprstuq})"

func isInstruction(b byte) bool {
	return b >= 0x80 && b <= 0x98 || strings.IndexByte(starters, b) >= 0
}

var errStack = errors.New("it uses a value that is not there")

type machine struct {
	s     *scan
	src   *source
	where string
	stack []value
	memo  map[int64]*value
	both  int   // places in the memo that the parent has too
	kept  int64 // bytes of texts
	parts int64 // values in tuples and dictionaries
	calls int   // names and calls seen
	ran   bool  // something was called

	// A strict machine stops where Python would, so that numbers and ordinary
	// texts do not look like a pickle. The other kind reads on, because that
	// can only show more.
	strict, wrong bool
	// Plain loaders do not step over the numbers of joblib.
	plain bool
	// The machine whose place a trial takes. Nothing of it is changed.
	parent *machine
}

// readPickles reads pickles that stand one after the other.
func (s *scan) readPickles(src *source, where string) {
	first, _, err := s.pickle(src, where, false)
	if err != nil {
		s.failed(where, err)
		return
	}
	s.morePickles(src, where, first)
}

// morePickles reads what stands behind the first pickle.
func (s *scan) morePickles(src *source, where string, first value) {
	torch := first.kind == number && first.text == torchMagic
	if torch && s.depth == 1 {
		s.report.Format = "pytorch (before 1.6)"
	}
	for count := 2; ; count++ {
		// Magic number, version, system, model, list of weights. Then only weights.
		if torch && count > 5 {
			return
		}
		next := src.peek(2)
		if len(next) == 0 {
			if torch {
				s.failed(where, io.ErrUnexpectedEOF)
			}
			return
		}
		if count > maxPickles {
			s.failed(where, errLimit)
			return
		}
		if torch || len(next) == 2 && next[0] == 0x80 && next[1] <= 5 {
			if _, _, err := s.pickle(src, where, false); err != nil {
				s.failed(where, err)
				return
			}
			continue
		}
		// A pickle without a mark at its start, or something else.
		at := src.pos
		try := s.try(src, where, nil)
		if try.found() {
			s.take(try, where)
		}
		if try.err != nil {
			if !try.found() {
				s.add(Note, KindExtra, where, fmt.Sprintf("more bytes follow after the pickle ends at byte %d; loaders do not read them", at))
			}
			return
		}
	}
}

// trial is a pickle that may be none.
type trial struct {
	s      *scan
	m      *machine
	result value
	err    error
}

// try reads a pickle and reports nothing. With a parent it goes on where the
// parent stands.
func (s *scan) try(src *source, where string, parent *machine) trial {
	t := trial{s: newScan("", 0, Limits{})}
	t.s.limits, t.s.depth, t.s.packs, t.s.cut, t.s.script = s.limits, s.depth, s.packs, s.cut, s.script
	t.m = &machine{s: t.s, src: src, where: where, memo: map[int64]*value{}, strict: true, plain: parent != nil, parent: parent}
	if parent != nil {
		s.limits.Steps -= int64(len(parent.stack))
		t.m.stack = append([]value(nil), parent.stack...)
	}
	t.result, t.err = t.m.run()
	return t
}

// found is true when the bytes are more than a chance likeness to a pickle.
func (t trial) found() bool {
	broke := errors.Is(t.err, errLimit) || errors.Is(t.err, io.ErrUnexpectedEOF)
	return t.s.report.Worst() == Danger || t.err == nil && t.m.calls > 0 || t.m.ran && broke
}

// take puts the findings of a trial into the report.
func (s *scan) take(t trial, where string) {
	for _, f := range t.s.report.Findings {
		s.add(f.Level, f.Kind, f.Where, f.What)
	}
	s.report.LeftOut += t.s.report.LeftOut
	maps.Copy(s.unknown, t.s.unknown)
	if t.err != nil {
		s.failed(where, t.err)
	}
}

// readTextPickle tries a pickle that has no mark at its start. The oldest form
// has none and looks like text, and Python does not ask for the mark in newer
// ones. It is true when the file is such a pickle. Nothing is reported for a
// text that only starts like one.
func (s *scan) readTextPickle(src *source, where, name string) bool {
	first := src.peek(1)
	if len(first) == 0 || !isInstruction(first[0]) {
		return false
	}
	if said := formatOfName(withoutPacking(name)); said == "pickle" || said == "pytorch" {
		s.readPickles(src, where)
		return true
	}
	// Pickles without any call can stand before the one that counts.
	for range maxPickles {
		try := s.try(src, where, nil)
		torch := try.err == nil && try.result.text == torchMagic
		if try.found() || torch || try.err == nil && src.done() {
			s.take(try, where)
			if try.err == nil {
				s.morePickles(src, where, try.result)
			}
			return true
		}
		if try.err != nil {
			return false
		}
		if next := src.peek(2); len(next) == 2 && next[0] == 0x80 && next[1] <= 5 {
			s.readPickles(src, where)
			return true
		}
	}
	s.failed(where, errLimit)
	return true
}

// alsoPickle looks at a file of another format, whose first bytes can be
// instructions as well. A loader of pickles does not ask for the format.
func (s *scan) alsoPickle(src *source, where string) {
	if first := src.peek(1); len(first) == 0 || !isInstruction(first[0]) {
		return
	}
	s.tryHere(src, inside(where, "read as a pickle"), nil)
}

// tryHere tries the next bytes of a source and leaves the source where it is. Of
// a packed part only the next bytes can be tried.
func (s *scan) tryHere(src *source, where string, parent *machine) {
	s.limits.Steps -= 100 // for the memory of a trial
	var here *source
	window := 0
	if src.at != nil {
		here = sectionOf(src.at, src.pos, src.size-src.pos, 4<<10)
	} else {
		next := src.peek(src.r.Size())
		if len(next) == src.r.Size() {
			window = len(next)
		}
		here = sectionOf(bytes.NewReader(next), 0, int64(len(next)), 4<<10)
	}
	try := s.try(here, where, parent)
	if window > 0 && errors.Is(try.err, io.ErrUnexpectedEOF) {
		try.err = nil
		s.take(try, where)
		s.add(NotRead, KindNotRead, where, "these bytes could also be instructions of a pickle, which were not followed to the end. Unpack the file and check it again")
		return
	}
	if try.found() {
		s.take(try, where)
	}
}

func (s *scan) pickle(src *source, where string, plain bool) (value, *machine, error) {
	m := &machine{s: s, src: src, where: where, memo: map[int64]*value{}, plain: plain}
	result, err := m.run()
	return result, m, err
}

func (m *machine) push(v value) { m.stack = append(m.stack, v) }

func (m *machine) pop() value {
	if len(m.stack) == 0 {
		m.wrong = true
		return value{}
	}
	v := m.stack[len(m.stack)-1]
	m.stack = m.stack[:len(m.stack)-1]
	m.wrong = m.wrong || v.kind == mark
	return v
}

func (m *machine) top() *value {
	if len(m.stack) == 0 {
		m.wrong = true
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
	m.wrong = true
	return nil
}

// keep copies values of a tuple or dictionary, as far as the memory for it goes.
func (m *machine) keep(items []value) *contents {
	n := min(len(items), keepItems)
	if m.parts += int64(n); m.parts > m.s.limits.Values {
		n = 0
	}
	return &contents{append([]value(nil), items[:n]...), n < len(items)}
}

func (m *machine) tuple(items []value) value { return value{kind: tuple, in: m.keep(items)} }

func (m *machine) textOf(n int64) error {
	limit := int64(keepText)
	if m.kept > m.s.limits.Values*keepShort/16 {
		limit = keepShort
	}
	content, err := m.src.text(n, limit)
	m.kept += int64(len(content))
	m.push(value{kind: text, text: content, cut: n > limit})
	return err
}

// pushLine puts a text on the stack that was read to the end of its line.
func (m *machine) pushLine(l string) {
	l = unescape(l)
	v := value{kind: text, text: l}
	if len(l) > keepText {
		v.text, v.cut = strings.Clone(l[:keepText]), true
	}
	m.push(v)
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
	m.push(value{kind: text, cut: true})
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

var nothing value

func (m *machine) remember(at int64) error {
	if int64(len(m.memo)) >= m.s.limits.Values {
		return errLimit
	}
	v := &nothing
	if top := *m.top(); top != nothing {
		v = &top
	}
	if m.parent != nil && m.memo[at] == nil && m.parent.memo[at] != nil {
		m.both++
	}
	m.memo[at] = v
	return nil
}

func (m *machine) recall(at int64) value {
	for from := m; from != nil; from = from.parent {
		if v := from.memo[at]; v != nil {
			return *v
		}
	}
	m.wrong = true
	return value{}
}

// remembered counts as Python does for MEMOIZE. A trial starts with what its
// parent has, and a place that both use counts once.
func (m *machine) remembered() int64 {
	n := len(m.memo)
	if m.parent != nil {
		n += len(m.parent.memo) - m.both
	}
	return int64(n)
}

var little = binary.LittleEndian

func (m *machine) run() (value, error) {
	src := m.src
	for {
		if m.s.limits.Steps--; m.s.limits.Steps < 0 || int64(len(m.stack)) > m.s.limits.Values {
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
			result := m.pop()
			if m.strict && m.wrong {
				return value{}, atByte(start, "%w", errStack)
			}
			return result, nil
		case '(':
			m.push(value{kind: mark})
		case '0':
			if len(m.stack) > 0 {
				m.stack = m.stack[:len(m.stack)-1]
			} else {
				m.wrong = true
			}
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
			m.push(value{kind: number, n: int64(int32(size(4)))}) // #nosec G115 -- four bytes with a sign
		case 'I', 'L':
			l := strings.TrimSpace(line())
			if op == 'L' {
				l = strings.TrimSuffix(l, "L")
			}
			n, bad := strconv.ParseInt(l, 0, 64) // as Python does: 0x10 and 1_000 too
			v := value{kind: number, n: n}
			if errors.Is(bad, strconv.ErrRange) {
				if len(l) < 100 {
					if all, ok := new(big.Int).SetString(l, 0); ok && all.String() == torchMagicText {
						v.text = torchMagic
					}
				}
			} else if bad != nil && err == nil {
				err = atByte(start, "a number that is none")
			}
			m.push(v)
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
			// More zeros do not change a number.
			if n > 8 && n <= 16 {
				for len(b) > 1 && b[len(b)-1] == 0 && b[len(b)-2] < 0x80 {
					b = b[:len(b)-1]
				}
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
				m.pushLine(l[1 : len(l)-1])
			}
		case 'V':
			m.pushLine(line())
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
			m.push(m.tuple(m.toMark()))
		case 0x85, 0x86, 0x87:
			n := min(int(op-0x84), len(m.stack))
			items := m.stack[len(m.stack)-n:]
			m.wrong = m.wrong || n < int(op-0x84) || slices.ContainsFunc(items, func(v value) bool { return v.kind == mark })
			m.stack = m.stack[:len(m.stack)-n]
			m.push(m.tuple(items))
		case ']', 0x8f:
			m.push(value{})
		case 'l', 0x91:
			m.toMark()
			m.push(value{})
		case '}':
			m.push(value{kind: dict, in: &contents{}})
		case 'd':
			m.push(value{kind: dict, in: m.keep(m.toMark())})
		case 'a':
			m.pop()
			m.top()
		case 'e', 0x90:
			m.toMark()
			m.top()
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
			err = m.remember(m.remembered())
		case 'g':
			at, _ := strconv.ParseInt(strings.TrimSpace(line()), 10, 64)
			m.push(m.recall(at))
		case 'h':
			m.push(m.recall(size(1)))
		case 'j':
			m.push(m.recall(size(4)))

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
			if name.kind != text || module.kind != text || name.cut || module.cut {
				m.s.add(Review, KindUnknown, m.where, "it names a program part in a way that could not be followed")
				m.push(value{kind: made, text: "a name that could not be followed"})
				break
			}
			m.push(m.name(module.text, name.text))
		case 'i': // INST
			module, name := line(), line()
			args := m.tuple(m.toMark())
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
			m.push(m.call(items[0], m.tuple(items[1:])))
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
		if err == nil && m.strict && m.wrong {
			err = atByte(start, "%w", errStack)
		}
		if err != nil {
			return value{}, err
		}
	}
}

// fill puts keys and values into the dictionary on top of the stack.
func (m *machine) fill(pairs []value) {
	d := m.top()
	if d.kind != dict || d.in == nil || m.plain {
		return
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if m.parts += 2; len(d.in.items) >= keepItems || m.parts > m.s.limits.Values {
			d.in.cut = true
			return
		}
		d.in.items = append(d.in.items, pairs[i], pairs[i+1])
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
		if name == "" || len(name) > keepText || strings.ContainsFunc(name, func(r rune) bool {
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
		// The exporter of TorchScript writes the layers of every network as
		// classes of this module, and their code is in the same file.
		if m.s.script && within(module, []string{"__torch__"}) {
			break
		}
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
	if what.kind != imported && what.kind != made {
		m.wrong = true // nothing that can be called
		return value{}
	}
	m.calls++
	m.ran = true
	full := what.full()
	switch what.kind {
	case imported:
		if level, _ := judgeImport(what.text, what.name); level == Danger {
			m.s.add(Danger, KindCode, m.where, "opening it calls "+printable(full)+shown(args))
		}
		switch full {
		case "builtins.getattr":
			if len(args.items()) >= 2 && args.items()[1].kind == text {
				return m.attribute(args.items()[0], args.items()[1].text)
			}
			m.s.add(Review, KindUnknown, m.where, "it looks up a function in a way that could not be followed")
		case "numpy.core._ufunc_reconstruct", "numpy._core._ufunc_reconstruct":
			if len(args.items()) >= 2 && args.items()[0].kind == text && args.items()[1].kind == text {
				return m.name(args.items()[0].text, args.items()[1].text)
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
	switch full {
	case "numpy.dtype":
		v.in = &contents{items: []value{args, {}}}
	case "copyreg._reconstructor", "copyreg.__newobj__", "copyreg.__newobj_ex__":
		// They make an object of the class that is their first argument.
		if of := args.items(); len(of) > 0 && of[0].kind == imported {
			v.text = of[0].full()
			if full == "copyreg._reconstructor" || len(of) == 1 {
				return v
			}
		}
	}
	if args.kind != tuple || len(args.items()) > 0 || !args.whole() {
		v.n = 1 // made with arguments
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
	case m.plain:
	case object.text == "numpy.dtype" && len(object.items()) == 2:
		object.in.items[1] = state
	case strings.HasSuffix(object.text, ".NumpyArrayWrapper"):
		if object.n != 0 {
			return fmt.Errorf("an array that was made in an unusual way at byte %d: %w", m.src.pos, errNotRead)
		}
		return m.joblibArray(state)
	}
	return nil
}

// joblibArray steps over the numbers that joblib writes into the middle of a
// pickle, right after the description of the array. Loaders other than joblib
// do not step over them: for those the numbers are instructions.
func (m *machine) joblibArray(state value) error {
	if next := m.src.peek(1); len(next) > 0 && isInstruction(next[0]) {
		m.s.tryHere(m.src, inside(m.where, "numbers of an array"), m)
	}
	fields := map[string]value{}
	for i, items := 0, state.items(); i+1 < len(items); i += 2 {
		fields[items[i].text] = items[i+1]
	}
	size, objects, ok := dtypeSize(fields["dtype"])
	if shape := fields["shape"]; state.kind != dict || !state.whole() || shape.kind != tuple || !shape.whole() || !ok {
		return fmt.Errorf("an array of unknown size at byte %d: %w", m.src.pos, errNotRead)
	}
	if objects {
		_, _, err := m.s.pickle(m.src, m.where, true)
		return err
	}
	for _, n := range fields["shape"].items() {
		if n.kind != number || n.n < 0 || n.n > 0 && size > math.MaxInt64/n.n {
			return atByte(m.src.pos, "an array with an impossible shape")
		}
		size *= n.n
	}
	if align, ok := fields["numpy_array_alignment_bytes"]; ok {
		if align.kind != number {
			return fmt.Errorf("an array of unknown size at byte %d: %w", m.src.pos, errNotRead)
		}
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
	parts := v.items()
	if v.text != "numpy.dtype" || len(parts) != 2 || len(parts[0].items()) == 0 {
		return 0, false, false
	}
	code := strings.TrimLeft(parts[0].items()[0].text, "<>|=")
	if code == "" {
		return 0, false, false
	}
	size, err := strconv.ParseInt(code[1:], 10, 32)
	if err != nil || size < 0 {
		return 0, false, false
	}
	if code[0] == 'U' {
		size *= 4
	}
	// Version, order, part, names, fields, size, alignment, flags, notes. NumPy
	// takes the size from there for texts and records.
	state := parts[1].items()
	if strings.IndexByte("SaUV", code[0]) >= 0 && parts[1].kind == tuple && (len(state) < 8 || state[5].kind != number || state[5].n != size) {
		return 0, false, false
	}
	objects = code[0] == 'O'
	if code[0] == 'V' && len(state) >= 8 {
		objects = state[7].n&1 != 0
	}
	return size, objects, true
}

// shown writes the first text of a call, without passwords and not too long.
func shown(args value) string {
	for _, a := range args.items() {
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
