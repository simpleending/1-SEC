package modelfile

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var formatNames = map[string]string{
	".pkl": "pickle", ".pickle": "pickle", ".joblib": "pickle", ".dill": "pickle", ".pt": "pytorch", ".pth": "pytorch",
	".ckpt": "pytorch", ".bin": "", ".safetensors": "safetensors", ".npy": "numpy", ".npz": "numpy", ".keras": "keras",
	".h5": "hdf5", ".hdf5": "hdf5", ".gguf": "gguf", ".onnx": "onnx", ".pb": "tensorflow",
}

// withoutPacking takes endings like ".gz" from a name.
func withoutPacking(name string) string {
	for slices.Contains([]string{".gz", ".z", ".bz2", ".zlib", ".xz", ".lzma", ".lz4", ".zst", ".zstd"}, path.Ext(name)) {
		name = strings.TrimSuffix(name, path.Ext(name))
	}
	return name
}

// IsModelName is true for the endings that model files have, packed or not.
func IsModelName(name string) bool {
	name = withoutPacking(strings.ToLower(name))
	_, ok := formatNames[path.Ext(name)]
	return ok || tensorFlowOther(name)
}

func formatOfName(name string) string { return formatNames[path.Ext(strings.ToLower(name))] }

// fits is true when a file with this ending can have that content.
func fits(said, found string) bool {
	switch said {
	case "pickle", "pytorch": // packed pickles and archives are ordinary here
		return found != "safetensors" && found != "gguf"
	case "numpy":
		return found == "numpy" || found == "zip"
	case "keras":
		return found == "zip" || found == "hdf5"
	}
	return said == found
}

func formatOf(head []byte, name string) string {
	starts := func(s string) bool { return bytes.HasPrefix(head, []byte(s)) }
	switch {
	case starts("PK\x03\x04"), starts("PK\x05\x06"):
		return "zip"
	case starts("\x93NUMPY"):
		return "numpy"
	case starts("\x89HDF\r\n\x1a\n"):
		return "hdf5"
	case starts("GGUF"):
		return "gguf"
	case starts("\x1f\x8b"):
		return "gzip"
	case starts("BZh"):
		return "bzip2"
	case starts("\xfd7zXZ\x00"):
		return "xz"
	case starts("\x5d\x00\x00"), starts("\x5d\x00") && len(head) > 13 && head[13] == 0 && (binary.LittleEndian.Uint64(head[5:])+1)>>48 == 0:
		return "lzma"
	case starts("\x04\x22\x4d\x18"):
		return "lz4"
	case starts("\x28\xb5\x2f\xfd"):
		return "zstandard"
	case len(head) > 262 && string(head[257:262]) == "ustar":
		return "tar"
	case len(head) > 1 && head[0] == 0x80 && head[1] <= 5:
		return "pickle"
	case len(head) > 1 && head[0] == 0x78 && (int(head[0])<<8|int(head[1]))%31 == 0 && (head[1] != '^' || isPacked(head)):
		return "zlib"
	case strings.HasSuffix(name, ".safetensors"), len(head) > 9 && head[8] == '{' && binary.LittleEndian.Uint64(head) <= maxTensorHeader && (head[9] == '"' || head[9] == '}'):
		return "safetensors"
	case strings.HasSuffix(name, ".onnx"):
		return "onnx"
	case strings.HasSuffix(name, ".pb"), tensorFlowOther(name):
		return "tensorflow"
	case path.Base(name) == "config.json", path.Base(name) == "tokenizer_config.json", path.Base(name) == "chat_template.json":
		return "json"
	case strings.HasSuffix(name, ".jinja"):
		return "template"
	}
	return ""
}

// isPacked tells a zlib stream that starts with "x^" from a text that does.
func isPacked(head []byte) bool {
	if !bytes.ContainsFunc(head[2:], func(r rune) bool { return r == utf8.RuneError || r < ' ' && r != '\n' && r != '\r' && r != '\t' }) {
		return false
	}
	r, err := zlib.NewReader(bytes.NewReader(head))
	if err == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
	}
	return err == nil || errors.Is(err, io.ErrUnexpectedEOF)
}

func (s *scan) readPacked(src *source, where, name, format string) {
	var r io.Reader
	var err error
	switch format {
	case "gzip":
		r, err = gzip.NewReader(src.r)
	case "zlib":
		r, err = zlib.NewReader(src.r)
	case "xz":
		r = newXZ(src.r, s.limits.Unpacked)
	case "lzma":
		r = newLZMA(src.r, s.limits.Unpacked)
	default:
		r = bzip2.NewReader(src.r)
	}
	if err != nil {
		s.failed(where, early(err))
		return
	}
	name = withoutPacking(name)
	// The report names the format of what is packed. A file can unpack to itself
	// without end, so the steps are counted.
	if s.packs++; s.packs > maxDepth {
		s.add(NotRead, KindNotRead, where, "files are packed into each other too deeply")
		return
	}
	s.depth--
	s.read(s.packedSource(r, -1), inside(where, format), name)
	s.depth++
}

// leaves is true for a name that reaches outside the folder it is unpacked to.
func leaves(name string) bool {
	name = strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(name, "/") || len(name) > 1 && name[1] == ':' {
		return true
	}
	clean := path.Clean(name)
	return clean == ".." || strings.HasPrefix(clean, "../")
}

func hasZipEnd(src *source) bool {
	n := min(src.size, 22+64<<10)
	tail := make([]byte, n)
	if _, err := src.at.ReadAt(tail, src.size-n); err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	i := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if i < 0 {
		return false
	}
	_, err := openZip(src)
	return err == nil || errors.Is(err, errLimit)
}

// openZip reads the list of contents. That list can name many files that are
// not there, and each takes more memory than its entry has bytes.
func openZip(src *source) (*zip.Reader, error) {
	list := &listReader{ReaderAt: src.at, left: maxZipList}
	z, err := zip.NewReader(list, src.size)
	if list.left < 0 {
		return nil, errLimit
	}
	list.opened = true
	return z, err
}

const maxZipList = 8 << 20

type listReader struct {
	io.ReaderAt
	left   int64
	opened bool
}

func (l *listReader) ReadAt(p []byte, at int64) (int, error) {
	if !l.opened {
		if l.left -= int64(len(p)); l.left < 0 {
			return 0, errLimit
		}
	}
	return l.ReaderAt.ReadAt(p, at)
}

func (s *scan) readZip(src *source, where string) {
	src, err := src.inMemory()
	if err != nil {
		s.failed(where, err)
		return
	}
	z, err := openZip(src)
	if err != nil && z == nil {
		// The list of contents stands at the end.
		if s.cut && !errors.Is(err, errLimit) {
			err = io.ErrUnexpectedEOF
		}
		s.failed(where, err)
		s.readZipStart(src, where)
		return
	}
	names := map[string]bool{}
	torch, keras, arrays := false, false, len(z.File) > 0
	for _, f := range z.File {
		names[path.Base(f.Name)] = true
		arrays = arrays && path.Ext(f.Name) == ".npy"
		torch = torch || path.Base(f.Name) == "data.pkl"
	}
	keras = names["config.json"] && (names["metadata.json"] || names["model.weights.h5"])
	format := "zip"
	switch {
	case torch && names["constants.pkl"]:
		format = "torchscript"
		s.add(NotRead, KindNotRead, where, "it holds a TorchScript program, which runs when the model is used and is not judged here")
	case torch:
		format = "pytorch"
	case keras:
		format = "keras"
	case arrays:
		format = "numpy"
	}
	if s.depth == 1 && where != atTheEnd {
		s.report.Format = format
	}
	known := format != "zip"
	defer func(script bool) { s.script = script }(s.script)
	s.script = format == "torchscript"
	for i, f := range z.File {
		if i == maxMembers {
			s.failed(where, errLimit)
			return
		}
		at := inside(where, printable(f.Name))
		if leaves(f.Name) {
			s.add(Danger, KindPath, at, "its name leads out of the folder it is unpacked to")
		}
		if f.Mode()&fs.ModeSymlink != 0 {
			s.add(Review, KindPath, at, "it is a link to another file")
		}
		if f.FileInfo().IsDir() || torch && rawWeights(f.Name) {
			continue
		}
		if f.Flags&1 != 0 {
			s.add(NotRead, KindNotRead, at, "it is locked with a password")
			continue
		}
		var member *source
		var packed io.ReadCloser
		if f.Method == zip.Store && f.CompressedSize64 == f.UncompressedSize64 {
			// #nosec G115 -- a size is not negative
			if offset, err := f.DataOffset(); err == nil && f.UncompressedSize64 <= uint64(src.size) {
				size := min(int64(f.UncompressedSize64), src.size-offset) // #nosec G115 -- not larger than the file
				member = atSource(io.NewSectionReader(src.at, offset, size), size)
			}
		}
		if member == nil {
			packed, err = f.Open()
			if err != nil {
				s.add(NotRead, KindNotRead, at, "it could not be unpacked: "+err.Error())
				continue
			}
			member = s.packedSource(packed, int64(min(f.UncompressedSize64, maxInMemory))) // #nosec G115 -- a small limit
		}
		known = s.member(member, at, f.Name, format) || known
		if packed != nil {
			_ = packed.Close()
		}
	}
	if !known && where != atTheEnd && s.depth == 1 {
		s.add(NotRead, KindNotRead, where, noneKnown)
	}
}

// readZipStart reads an archive without its list of contents: a download that
// stopped, or a list that was broken so that checkers give up. PyTorch puts the
// pickle first.
func (s *scan) readZipStart(src *source, where string) {
	data := make([]byte, min(src.size, maxInMemory))
	n, _ := src.at.ReadAt(data, 0)
	data = data[:n]
	for count := 0; ; count++ {
		if count == maxMembers {
			s.failed(where, errLimit)
			return
		}
		i := bytes.Index(data, []byte("PK\x03\x04"))
		if i < 0 || len(data) < i+30 {
			return
		}
		h := data[i:]
		names, extra := int(little.Uint16(h[26:])), int(little.Uint16(h[28:]))
		data = h[4:]
		if len(h) < 30+names+extra {
			return
		}
		name, content := string(h[30:30+names]), h[30+names+extra:]
		if size := int(little.Uint32(h[18:])); size > 0 && size < len(content) {
			content = content[:size]
		}
		if name == "" || strings.HasSuffix(name, "/") || rawWeights(name) {
			continue
		}
		if strings.HasSuffix(name, "data.pkl") && s.depth == 1 {
			s.report.Format = "pytorch"
		}
		member := atSource(bytes.NewReader(content), int64(len(content)))
		if little.Uint16(h[8:]) == zip.Deflate {
			member = s.packedSource(flate.NewReader(bytes.NewReader(content)), -1)
		}
		s.member(member, inside(where, printable(name)), name, "zip")
	}
}

// member reads one file of an archive. It is true when its format is known.
func (s *scan) member(src *source, where, name, format string) bool {
	base := strings.ToLower(path.Base(name))
	switch {
	case format == "keras" && base == "config.json":
		s.readKerasConfig(src, where)
		return true
	case format == "torchscript" && !strings.HasSuffix(base, ".pkl"):
		return true
	case strings.HasSuffix(base, ".py"):
		s.add(Note, KindExtra, where, "a Python program next to the weights; it is not read")
		return false
	}
	head := src.peek(512)
	if formatOf(head, base) == "" && !IsModelName(base) {
		// Any member can be a pickle of the oldest form, also without a telling name.
		if s.readTextPickle(src, where, base) {
			return true
		}
		if err := src.broken(); err != nil {
			s.failed(where, err)
		}
		return false
	}
	s.read(src, where, base)
	return true
}

// rawWeights are numbers that PyTorch reads as numbers only.
func rawWeights(name string) bool {
	dir, base := path.Split(name)
	if base == "" || strings.Trim(base, "0123456789") != "" {
		return false
	}
	switch path.Base(dir) {
	case "data", "constants", "tensors", "xl_model_data":
		return true
	}
	return false
}

func (s *scan) readTar(src *source, where string) {
	if s.depth == 1 {
		s.report.Format = "tar"
	}
	t := tar.NewReader(src.r)
	known := false
	for n := 0; ; n++ {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || n == maxMembers {
			if err == nil {
				err = errLimit
			}
			s.failed(where, early(err))
			return
		}
		at := inside(where, printable(h.Name))
		if leaves(h.Name) {
			s.add(Danger, KindPath, at, "its name leads out of the folder it is unpacked to")
		}
		switch h.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			if leaves(path.Join(path.Dir(h.Name), h.Linkname)) || leaves(h.Linkname) && h.Typeflag == tar.TypeLink || strings.HasPrefix(h.Linkname, "/") {
				s.add(Danger, KindPath, at, "it is a link that leads out of the folder it is unpacked to")
			}
			continue
		case tar.TypeReg:
		default:
			continue
		}
		member := s.packedSource(t, h.Size)
		switch base := path.Base(h.Name); base {
		case "storages", "tensors":
			s.readOldTensors(member, at, base)
			known = true
		default:
			known = s.member(member, at, h.Name, "tar") || known
		}
	}
	if !known && s.depth == 1 {
		s.add(NotRead, KindNotRead, where, noneKnown)
	}
}

// readOldTensors reads the weights of the first PyTorch files. There a small
// pickle stands before the numbers of each tensor.
func (s *scan) readOldTensors(src *source, where, base string) {
	if s.depth == 1 {
		s.report.Format = "pytorch (before 0.2)"
	}
	read := func() error {
		count, _, err := s.pickle(src, where, false)
		if err != nil {
			return err
		}
		for range min(count.n, maxPickles*10) {
			about, _, err := s.pickle(src, where, false)
			if err != nil {
				return err
			}
			if base == "tensors" {
				dims, err := src.uint(little, 4)
				if err != nil || dims > 64 {
					return cmpErr(err, errors.New("a tensor with too many dimensions"))
				}
				// Unused bytes, the shape, the steps and the start.
				if err := src.skip(4 + 16*int64(dims) + 8); err != nil {
					return err
				}
				continue
			}
			n, err := src.uint(little, 8)
			if err != nil {
				return err
			}
			size := int64(0)
			if parts := about.items(); len(parts) == 3 {
				size = storageSize[strings.TrimSuffix(parts[2].name, "Storage")]
			}
			if size == 0 || n > 1<<50 {
				return fmt.Errorf("weights of unknown size at byte %d: %w", src.pos, errNotRead)
			}
			if err := src.skip(int64(n) * size); err != nil {
				return err
			}
		}
		if !src.done() {
			s.readPickles(src, where)
		}
		return nil
	}
	if err := read(); err != nil {
		s.failed(where, err)
	}
}

var storageSize = map[string]int64{"Double": 8, "Float": 4, "Half": 2, "BFloat16": 2, "Long": 8, "Int": 4, "Short": 2, "Char": 1, "Byte": 1, "Bool": 1}

func cmpErr(err, other error) error {
	if err != nil {
		return err
	}
	return other
}

var objectArray = regexp.MustCompile(`(['"]\d*|[<>|=,)]\s*\d*)O\d*['"]`)

// readNumPy reads the description of an array. Only an array of Python objects
// holds a pickle; all others hold numbers.
func (s *scan) readNumPy(src *source, where string) {
	err := func() error {
		if err := src.skip(6); err != nil {
			return err
		}
		version, err := src.uint(little, 2)
		if err != nil {
			return err
		}
		width := 4
		if version&0xff == 1 {
			width = 2
		}
		n, err := src.uint(little, width)
		if err != nil {
			return err
		}
		if n > 1<<20 {
			return errors.New("a description of the array that is too long")
		}
		about, err := src.text(int64(n), 1<<20)
		if err != nil {
			return err
		}
		if !strings.Contains(about, "'descr':") {
			return errors.New("the description of the array is missing")
		}
		// Python takes the last of two equal keys, and an escape can write an O.
		switch {
		case objectArray.MatchString(about) || strings.Contains(about, `\`):
			s.readPickles(src, where)
		case strings.Contains(strings.ReplaceAll(about, "fortran_order", ""), "O"):
			s.alsoPickle(src, where)
		}
		return nil
	}()
	if err != nil {
		s.failed(where, err)
	}
}

// Formats are the names that settings and reports use.
var Formats = []string{"gguf", "hdf5", "keras", "numpy", "onnx", "pickle", "pytorch", "safetensors", "tensorflow", "torchscript"}

// KnownFormats checks a list of formats from a setting.
func KnownFormats(names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if !slices.Contains(Formats, name) {
			return nil, fmt.Errorf("%q is no format known here; use %s", name, strings.Join(Formats, ", "))
		}
		out = append(out, name)
	}
	return out, nil
}

// Allowed compares the format that was found. Settings files next to a model
// are no model. A packed pickle is a pickle.
func Allowed(found string, allowed []string) bool {
	switch {
	case found == "json" || found == "template":
		return true
	case strings.HasPrefix(found, "pytorch"):
		found = "pytorch"
	}
	return slices.Contains(allowed, found)
}

// FormatByName guesses the format from the ending, or gives "".
func FormatByName(name string) string { return formatOfName(name) }
