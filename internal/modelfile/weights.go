package modelfile

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	maxTensorHeader = 100_000_000 // the limit of the safetensors library
	maxTensorDims   = 64
)

var tensorTypeSize = map[string]int64{
	"BOOL": 1, "U8": 1, "I8": 1, "F8_E4M3": 1, "F8_E5M2": 1, "I16": 2, "U16": 2, "F16": 2, "BF16": 2,
	"I32": 4, "U32": 4, "F32": 4, "I64": 8, "U64": 8, "F64": 8, "C64": 8,
}

// readSafetensors checks the description of the weights. The format itself can
// hold no code, so a mistake in it is a damaged file and not an attack.
func (s *scan) readSafetensors(src *source, where string) {
	err := func() error {
		n, err := src.uint(little, 8)
		if err != nil {
			return err
		}
		if n < 2 || n > maxTensorHeader {
			return errors.New("the length of the description is impossible")
		}
		if int64(n) > 32*s.limits.Values {
			return errLimit
		}
		if src.size >= 0 && int64(n) > src.size-src.pos {
			return io.ErrUnexpectedEOF
		}
		raw, err := src.bytes(int64(n))
		if err != nil {
			return err
		}
		var entries map[string]json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			return errors.New("the description is not valid JSON")
		}
		type tensor struct {
			DType string  `json:"dtype"`
			Shape []int64 `json:"shape"`
			Range []int64 `json:"data_offsets"`
			name  string
		}
		var tensors []tensor
		for name, entry := range entries {
			if name == "__metadata__" {
				s.judgeMetadata(string(entry), where)
				continue
			}
			t := tensor{name: printable(name)}
			if json.Unmarshal(entry, &t) != nil || len(t.Range) != 2 || t.Range[0] < 0 || t.Range[1] < t.Range[0] {
				return fmt.Errorf("the entry of %q is not valid", t.name)
			}
			if len(t.Shape) > maxTensorDims {
				return fmt.Errorf("%q has %d dimensions", t.name, len(t.Shape))
			}
			if size, known := tensorTypeSize[t.DType]; known {
				for _, n := range t.Shape {
					if n < 0 || n > 0 && size > 1<<56/n {
						return fmt.Errorf("the shape of %q is impossible", t.name)
					}
					size *= n
				}
				if size != t.Range[1]-t.Range[0] {
					return fmt.Errorf("the shape of %q does not match its %d bytes", t.name, t.Range[1]-t.Range[0])
				}
			}
			tensors = append(tensors, t)
		}
		slices.SortFunc(tensors, func(a, b tensor) int {
			return cmp.Or(cmp.Compare(a.Range[0], b.Range[0]), cmp.Compare(a.Range[1], b.Range[1]))
		})
		end := int64(0)
		for _, t := range tensors {
			if t.Range[0] != end {
				return fmt.Errorf("the weights of %q leave a gap or lie over others", t.name)
			}
			end = t.Range[1]
		}
		if src.size >= 0 {
			if left := src.size - src.pos; left < end {
				return io.ErrUnexpectedEOF
			} else if left > end && !s.cut {
				s.add(Review, KindExtra, where, fmt.Sprintf("%d bytes after the last weights belong to nothing", left-end))
			}
		}
		return nil
	}()
	if err != nil {
		s.failed(where, err)
	}
}

func (s *scan) judgeMetadata(text, where string) {
	for _, word := range []string{"__reduce__", "os.system", "builtins.eval", "__import__"} {
		if strings.Contains(text, word) {
			s.add(Review, KindMetadata, where, "its notes hold words of Python code: "+word)
			return
		}
	}
}

// readGGUF reads the settings of a GGUF file and the chat template in them.
func (s *scan) readGGUF(src *source, where string) {
	if err := s.gguf(src, where); err != nil {
		s.failed(where, err)
	}
}

const maxTemplate = 4 << 20

func (s *scan) gguf(src *source, where string) error {
	if err := src.skip(4); err != nil {
		return err
	}
	head := src.peek(4)
	if len(head) < 4 {
		return io.ErrUnexpectedEOF
	}
	var order binary.ByteOrder = little
	if little.Uint32(head) > 0xffff {
		order = binary.BigEndian
	}
	number := func(n int) (uint64, error) { return src.uint(order, n) }
	version, _ := number(4)
	if version < 1 || version > 3 {
		return fmt.Errorf("GGUF version %d: %w", version, errNotRead)
	}
	wide := 8
	if version == 1 {
		wide = 4
	}
	tensors, err := number(wide)
	if err != nil {
		return err
	}
	settings, err := number(wide)
	if err != nil {
		return err
	}
	text := func(limit int64) (string, error) {
		n, err := number(wide)
		if err != nil {
			return "", err
		}
		if n > 1<<40 {
			return "", errors.New("a text that is too long")
		}
		if int64(n) > limit {
			limit = 0
		}
		return src.text(int64(n), limit)
	}
	sizes := [...]int64{1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8}
	var skip func(kind uint64, depth int) error
	skip = func(kind uint64, depth int) error {
		switch {
		case kind == 8:
			_, err := text(0)
			return err
		case kind == 9 && depth < 4:
			of, err := number(4)
			if err != nil {
				return err
			}
			n, err := number(wide)
			if err != nil {
				return err
			}
			if of < uint64(len(sizes)) && sizes[of] > 0 {
				if n > 1<<40 {
					return errors.New("a list that is too long")
				}
				return src.skip(int64(n) * sizes[of])
			}
			for range n {
				if s.limits.Steps--; s.limits.Steps < 0 {
					return errLimit
				}
				if err := skip(of, depth+1); err != nil {
					return err
				}
			}
			return nil
		case kind < uint64(len(sizes)) && sizes[kind] > 0:
			return src.skip(sizes[kind])
		}
		return fmt.Errorf("a setting of unknown kind %d", kind)
	}
	align := uint64(32)
	for range settings {
		if s.limits.Steps--; s.limits.Steps < 0 {
			return errLimit
		}
		key, err := text(1 << 10)
		if err != nil {
			return err
		}
		kind, err := number(4)
		if err != nil {
			return err
		}
		switch {
		case kind == 8 && strings.HasPrefix(key, "tokenizer.chat_template"):
			template, err := text(maxTemplate)
			if err != nil {
				return err
			}
			if template == "" {
				s.add(NotRead, KindNotRead, inside(where, printable(key)), "the chat template is empty or too long to read")
			}
			s.judgeTemplate(template, inside(where, printable(key)))
		case kind == 4 && key == "general.alignment":
			if align, err = number(4); err != nil {
				return err
			}
			align = max(align, 1)
		default:
			if err := skip(kind, 0); err != nil {
				return err
			}
		}
	}
	last := uint64(0)
	for range tensors {
		if s.limits.Steps--; s.limits.Steps < 0 {
			return errLimit
		}
		if _, err := text(1 << 10); err != nil {
			return err
		}
		dims, err := number(4)
		if err != nil {
			return err
		}
		if dims > maxTensorDims {
			return fmt.Errorf("weights with %d dimensions", dims)
		}
		if err := src.skip(int64(dims)*int64(wide) + 4); err != nil {
			return err
		}
		offset, err := number(8)
		if err != nil {
			return err
		}
		last = max(last, offset)
	}
	start := (uint64(src.pos) + align - 1) / align * align // #nosec G115 -- a place in a file is not negative
	if src.size >= 0 && tensors > 0 && (last >= uint64(src.size) || start+last >= uint64(src.size)) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// onnxFields names the parts of an ONNX model that are walked through: its
// graphs, and everything that can point to another file.
var onnxFields = map[string]map[uint64]string{
	"model":     {7: "graph", 8: "opset", 20: "training", 25: "function"},
	"training":  {1: "graph", 2: "graph"},
	"graph":     {1: "node", 5: "tensor", 15: "sparse"},
	"node":      {5: "attribute", 7: "used domain"},
	"attribute": {5: "tensor", 6: "graph", 10: "tensor", 11: "graph", 22: "sparse", 23: "sparse"},
	"sparse":    {1: "tensor", 2: "tensor"},
	"function":  {7: "node", 9: "opset", 10: "own domain", 11: "attribute"},
	"opset":     {1: "used domain"},
	"tensor":    {13: "external"},
	"external":  {1: "key", 2: "value"},
}

// external is one entry of the description of weights in another file. The key
// and the value can stand in any order, and more than once.
type external struct {
	location bool
	values   []string
	cut      bool
}

type onnx struct {
	s          *scan
	where      string
	outside    external
	used, own  map[string]bool
	files      map[string]bool
	graphFound bool
}

func (s *scan) readONNX(src *source, where string) {
	o := &onnx{s: s, where: where, used: map[string]bool{}, own: map[string]bool{}, files: map[string]bool{}}
	err := o.walk(src, src.size, "model", 0)
	if err == nil && !o.graphFound {
		err = errors.New("there is no model in it")
	}
	if err != nil {
		s.failed(where, err)
	}
	for domain := range o.used {
		ordinary := domain == "" || domain == "ai.onnx" || strings.HasPrefix(domain, "ai.onnx.") || domain == "com.microsoft" || strings.HasPrefix(domain, "com.microsoft.")
		if !ordinary && !o.own[domain] {
			s.add(Review, KindUnknown, where, "it needs a program library for its own operations: "+printable(domain))
		}
	}
	if len(o.files) > 0 {
		s.add(Note, KindNotRead, where, fmt.Sprintf("its weights are in %d other file(s) next to it", len(o.files)))
	}
}

func varint(src *source) (uint64, error) {
	var v uint64
	for shift := 0; shift < 70; shift += 7 {
		b, err := src.byte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, nil
		}
	}
	return 0, atByte(src.pos, "a number that is too long")
}

// fields goes through one part of a file in the form of Protocol Buffers and
// calls each for every field that has a length.
func (s *scan) fields(src *source, end int64, depth int, form string, each func(field uint64, n int64) error) error {
	if depth > 64 {
		return errLimit
	}
	for end < 0 && !src.done() || end >= 0 && src.pos < end {
		if s.limits.Steps--; s.limits.Steps < 0 {
			return errLimit
		}
		start := src.pos
		tag, err := varint(src)
		if err != nil {
			return err
		}
		switch tag & 7 {
		case 0:
			_, err = varint(src)
		case 1:
			err = src.skip(8)
		case 5:
			err = src.skip(4)
		case 2:
			var n uint64
			if n, err = varint(src); err != nil {
				return err
			}
			if n > 1<<50 || end >= 0 && int64(n) > end-src.pos {
				if src.size >= 0 && end == src.size {
					return io.ErrUnexpectedEOF
				}
				return atByte(start, "a part that is longer than the file")
			}
			err = each(tag>>3, int64(n))
		case 3: // an old way to frame a part; the real libraries step over it
			err = s.skipGroup(src, end, tag>>3, depth+1, form)
		default:
			err = atByte(start, "this is not %s", form)
		}
		if err != nil {
			return err
		}
	}
	if end >= 0 && src.pos > end {
		return atByte(src.pos, "a part that is longer than its frame")
	}
	return nil
}

func (s *scan) skipGroup(src *source, end int64, number uint64, depth int, form string) error {
	if depth > 64 {
		return errLimit
	}
	for {
		if s.limits.Steps--; s.limits.Steps < 0 {
			return errLimit
		}
		start := src.pos
		tag, err := varint(src)
		if err != nil {
			return err
		}
		switch tag & 7 {
		case 0:
			_, err = varint(src)
		case 1:
			err = src.skip(8)
		case 5:
			err = src.skip(4)
		case 2:
			var n uint64
			if n, err = varint(src); err == nil && (n > 1<<50 || end >= 0 && int64(n) > end-src.pos) {
				err = atByte(start, "a part that is longer than the file")
			}
			if err == nil {
				err = src.skip(int64(n)) // #nosec G115 -- n is at most 1<<50, see above
			}
		case 3:
			err = s.skipGroup(src, end, tag>>3, depth+1, form)
		case 4:
			if tag>>3 == number {
				return nil
			}
			fallthrough
		default:
			err = atByte(start, "this is not %s", form)
		}
		if err != nil {
			return err
		}
	}
}

func (o *onnx) walk(src *source, end int64, message string, depth int) error {
	o.graphFound = o.graphFound || message == "graph"
	return o.s.fields(src, end, depth, "ONNX", func(field uint64, n int64) error {
		return o.part(src, n, onnxFields[message][field], depth)
	})
}

func (o *onnx) part(src *source, n int64, name string, depth int) error {
	switch name {
	case "":
		return src.skip(n)
	case "external":
		o.outside = external{}
		err := o.walk(src, src.pos+n, name, depth+1)
		o.judgeExternal()
		return err
	case "key", "value", "used domain", "own domain":
		const limit = 4 << 10
		text, err := src.text(n, limit)
		switch {
		case err != nil:
		case name == "key":
			o.outside.location = o.outside.location || text == "location"
		case name == "value":
			if o.outside.cut = o.outside.cut || n > limit || len(o.outside.values) == 16; !o.outside.cut {
				o.outside.values = append(o.outside.values, text)
			}
		case name == "used domain" && len(o.used) < 1000:
			o.used[text] = true
		case name == "own domain" && len(o.own) < 1000:
			o.own[text] = true
		}
		return err
	}
	return o.walk(src, src.pos+n, name, depth+1)
}

func (o *onnx) judgeExternal() {
	if !o.outside.location {
		return
	}
	if o.outside.cut {
		o.s.add(NotRead, KindNotRead, o.where, "the name of a file with weights is too long to read")
	}
	for _, file := range o.outside.values {
		if leaves(file) {
			o.s.add(Danger, KindPath, o.where, "it reads its weights from outside the folder of the model: "+printable(file))
		} else if len(o.files) < maxMembers {
			o.files[file] = true
		}
	}
}
