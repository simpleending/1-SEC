package deepfake

// Bounded readers for the formats that carry Content Credentials: JPEG APP11
// segments, the PNG caBX chunk, JUMBF boxes and a small CBOR subset. Every input
// is hostile, so sizes are checked against the bytes present before use.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"strings"
	"unicode/utf8"
)

const (
	maxJUMBFDepth = 8
	maxJUMBFBoxes = 4096
	maxCBORDepth  = 16
	maxCBORItems  = 20000
)

var (
	errCredentialFormat      = errors.New("the credential data is malformed")
	errCredentialUnsupported = errors.New("the credential uses a feature that is not supported")
)

func malformed(why string) error   { return fmt.Errorf("%w: %s", errCredentialFormat, why) }
func unsupported(why string) error { return fmt.Errorf("%w: %s", errCredentialUnsupported, why) }

// embeddedStore is a manifest store and the exact range of file bytes that hold
// it. Every byte in the range belongs to the store or to its checked framing.
type embeddedStore struct {
	data       []byte
	start, end int
	bmff       bool // the content hash works on boxes
	loose      bool // a file type whose content hash is not checked
}

func isJPEG(raw []byte) bool { return bytes.HasPrefix(raw, []byte{0xFF, 0xD8, 0xFF}) }
func isPNG(raw []byte) bool  { return bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")) }

// findStore returns nil when the image carries no manifest store.
func findStore(raw []byte) (*embeddedStore, error) {
	var store *embeddedStore
	var err error
	switch {
	case isJPEG(raw):
		store, err = jpegStore(raw)
	case isPNG(raw):
		store, err = pngStore(raw)
	default:
		switch format := mediaFormat(raw); format {
		case "":
			return nil, unsupported("this file type is not known here")
		case "WebP", "WAV", "AVI":
			store, err = riffStore(raw)
		case "MP4", "MOV", "M4A", "HEIC", "AVIF":
			store, err = bmffStore(raw)
		default:
			store, err = looseStore(raw)
		}
	}
	if err != nil && store == nil {
		return nil, unsupported("the file is damaged or cut off")
	}
	if store == nil || err != nil {
		return nil, err
	}
	if _, _, size, err := readBox(store.data); err != nil || size != len(store.data) {
		return nil, malformed("the manifest store does not fill its container exactly")
	}
	return store, nil
}

// jpegStore and pngStore return what they found before an error.
func jpegStore(raw []byte) (*embeddedStore, error) {
	var store *embeddedStore
	var instance uint16
	var next uint32
	var header []byte
	for pos := 2; ; {
		start := pos
		for pos < len(raw) && raw[pos] == 0xFF {
			pos++
		}
		if pos == start || pos >= len(raw) {
			return store, malformed("the JPEG header is not readable")
		}
		marker := raw[pos]
		pos++
		if marker == 0xDA || marker == 0xD9 { // image data or end of image
			return store, nil
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			continue
		}
		if len(raw)-pos < 2 {
			return store, malformed("the JPEG header is not readable")
		}
		size := int(binary.BigEndian.Uint16(raw[pos:]))
		if size < 2 || size > len(raw)-pos {
			return store, malformed("the JPEG header is not readable")
		}
		segment := raw[pos+2 : pos+size]
		pos += size
		// APP11 JUMBF: "JP", instance, sequence, then a box header that every
		// segment of the same box repeats.
		if marker != 0xEB || len(segment) < 16 || string(segment[:2]) != "JP" {
			continue
		}
		en, sequence, body := binary.BigEndian.Uint16(segment[2:]), binary.BigEndian.Uint32(segment[4:]), segment[8:]
		if sequence == 1 {
			if !isStoreStart(body) {
				continue
			}
			if store != nil {
				return store, malformed("the image carries more than one manifest store")
			}
			headerSize := 8
			if binary.BigEndian.Uint32(body) == 1 {
				headerSize = 16
			}
			store = &embeddedStore{data: bytes.Clone(body), start: start, end: pos}
			instance, next, header = en, 2, body[:headerSize]
			continue
		}
		if store == nil || en != instance {
			continue
		}
		if sequence != next || start != store.end || !bytes.HasPrefix(body, header) {
			return store, malformed("the manifest store segments are out of order or not adjacent")
		}
		store.data = append(store.data, body[len(header):]...)
		store.end = pos
		next++
	}
}

func pngStore(raw []byte) (*embeddedStore, error) {
	var store *embeddedStore
	for pos := 8; ; {
		if len(raw)-pos < 12 {
			return store, malformed("the PNG structure is not readable")
		}
		size := uint64(binary.BigEndian.Uint32(raw[pos:]))
		// #nosec G115 -- at least 12 bytes are left, checked above.
		if size > uint64(len(raw)-pos-12) {
			return store, malformed("the PNG structure is not readable")
		}
		// #nosec G115 -- size fits in the bytes that are left.
		end := pos + 12 + int(size)
		switch string(raw[pos+4 : pos+8]) {
		case "IEND":
			return store, nil
		case "caBX":
			if store != nil {
				return store, malformed("the image carries more than one manifest store")
			}
			if crc32.ChecksumIEEE(raw[pos+4:end-4]) != binary.BigEndian.Uint32(raw[end-4:]) {
				return &embeddedStore{}, malformed("the caBX chunk checksum is wrong")
			}
			store = &embeddedStore{data: raw[pos+8 : end-4], start: pos, end: end}
		}
		pos = end
	}
}

// jumbfBox is a JUMBF superbox. contents excludes the box header, which is what
// a hashed URI covers.
type jumbfBox struct {
	kind     string // first four bytes of the type UUID
	label    string
	contents []byte
	children []*jumbfBox
	data     []dataBox
}

type dataBox struct {
	kind string
	data []byte
}

var jumbfTypeSuffix = []byte{0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}

func isStoreStart(data []byte) bool {
	header := 8
	if len(data) >= 4 && binary.BigEndian.Uint32(data) == 1 {
		header = 16
	}
	return len(data) >= header+24 && string(data[4:8]) == "jumb" && string(data[header+4:header+8]) == "jumd" &&
		string(data[header+8:header+12]) == "c2pa" && bytes.Equal(data[header+12:header+24], jumbfTypeSuffix)
}

func readBox(data []byte) (kind string, contents []byte, size int, err error) {
	if len(data) < 8 {
		return "", nil, 0, malformed("truncated box")
	}
	length, header := uint64(binary.BigEndian.Uint32(data)), 8
	switch length {
	case 0:
		length = uint64(len(data))
	case 1:
		if len(data) < 16 {
			return "", nil, 0, malformed("truncated box")
		}
		length, header = binary.BigEndian.Uint64(data[8:]), 16
	}
	if length < uint64(header) || length > uint64(len(data)) {
		return "", nil, 0, malformed("box size does not fit")
	}
	// #nosec G115 -- length is at most len(data).
	return string(data[4:8]), data[header:length], int(length), nil
}

func parseJUMBF(contents []byte, depth int, budget *int) (*jumbfBox, error) {
	if *budget--; *budget < 0 || depth > maxJUMBFDepth {
		return nil, malformed("too many or too deeply nested boxes")
	}
	kind, desc, size, err := readBox(contents)
	if err != nil {
		return nil, err
	}
	if kind != "jumd" || len(desc) < 17 {
		return nil, malformed("box has no description")
	}
	box := &jumbfBox{contents: contents}
	if bytes.Equal(desc[4:16], jumbfTypeSuffix) {
		box.kind = string(desc[:4])
	}
	if desc[16]&2 != 0 {
		label, _, terminated := bytes.Cut(desc[17:], []byte{0})
		if !terminated || !utf8.Valid(label) {
			return nil, malformed("box label is not readable")
		}
		box.label = string(label)
	}
	labels := map[string]bool{}
	for rest := contents[size:]; len(rest) > 0; rest = rest[size:] {
		var body []byte
		if kind, body, size, err = readBox(rest); err != nil {
			return nil, err
		}
		if kind != "jumb" {
			if *budget--; *budget < 0 {
				return nil, malformed("too many or too deeply nested boxes")
			}
			box.data = append(box.data, dataBox{kind, body})
			continue
		}
		child, err := parseJUMBF(body, depth+1, budget)
		if err != nil {
			return nil, err
		}
		if labels[child.label] {
			return nil, malformed("two boxes share one label")
		}
		labels[child.label] = true
		box.children = append(box.children, child)
	}
	return box, nil
}

// cbor returns the content of a superbox that holds exactly one CBOR box.
func (b *jumbfBox) cbor() ([]byte, error) {
	if len(b.data) != 1 || b.data[0].kind != "cbor" || len(b.children) != 0 {
		return nil, malformed("a CBOR box is missing")
	}
	return b.data[0].data, nil
}

// CBOR items decode to int64, []byte, string, []any, map[any]any (integer or
// text keys), bool, float64, nil and cborTag.
type cborTag struct {
	number uint64
	value  any
}

type cborReader struct {
	data  []byte
	items int
}

func decodeCBOR(data []byte) (any, error) {
	r := &cborReader{data: data}
	value, err := r.item(0)
	if err != nil {
		return nil, err
	}
	if len(r.data) != 0 {
		return nil, malformed("data follows the CBOR item")
	}
	return value, nil
}

func (r *cborReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)) {
		return nil, malformed("truncated CBOR")
	}
	out := r.data[:n]
	r.data = r.data[n:]
	return out, nil
}

func (r *cborReader) item(depth int) (any, error) {
	if r.items++; r.items > maxCBORItems || depth > maxCBORDepth {
		return nil, malformed("too many or too deeply nested CBOR items")
	}
	first, err := r.take(1)
	if err != nil {
		return nil, err
	}
	major, info := first[0]>>5, first[0]&31
	argument := uint64(info)
	switch {
	case info == 31 && major >= 2 && major <= 5:
		return r.indefinite(major, depth)
	case info > 27: // reserved, or a break byte out of place
		return nil, malformed("invalid CBOR length")
	case info >= 24:
		raw, err := r.take(1 << (info - 24))
		if err != nil {
			return nil, err
		}
		argument = 0
		for _, b := range raw {
			argument = argument<<8 | uint64(b)
		}
	}
	switch major {
	case 0, 1:
		if argument > math.MaxInt64 {
			return nil, unsupported("CBOR integer above 63 bits")
		}
		if major == 1 {
			return -1 - int64(argument), nil
		}
		return int64(argument), nil
	case 2:
		return r.take(argument)
	case 3:
		text, err := r.take(argument)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(text) {
			return nil, malformed("CBOR text is not UTF-8")
		}
		return string(text), nil
	case 4:
		list := []any{}
		for ; argument > 0; argument-- {
			if list, err = r.element(list, depth); err != nil {
				return nil, err
			}
		}
		return list, nil
	case 5:
		object := map[any]any{}
		for ; argument > 0; argument-- {
			if err := r.entry(object, depth); err != nil {
				return nil, err
			}
		}
		return object, nil
	case 6:
		value, err := r.item(depth + 1)
		return cborTag{argument, value}, err
	}
	switch info {
	case 20, 21:
		return info == 21, nil
	case 22, 23:
		return nil, nil
	case 25: // half precision never matters to verification
		return math.NaN(), nil
	case 26:
		return float64(math.Float32frombits(uint32(argument))), nil
	case 27:
		return math.Float64frombits(argument), nil
	}
	return nil, unsupported("CBOR simple value")
}

func (r *cborReader) element(list []any, depth int) ([]any, error) {
	value, err := r.item(depth + 1)
	return append(list, value), err
}

func (r *cborReader) entry(object map[any]any, depth int) error {
	key, err := r.item(depth + 1)
	if err != nil {
		return err
	}
	switch key.(type) {
	case int64, string:
	default:
		return unsupported("CBOR map key type")
	}
	if _, repeated := object[key]; repeated {
		return malformed("repeated CBOR map key")
	}
	object[key], err = r.item(depth + 1)
	return err
}

// indefinite reads a string, array or map that ends with a break byte.
func (r *cborReader) indefinite(major byte, depth int) (any, error) {
	list, object, joined := []any{}, map[any]any{}, []byte{}
	for {
		if len(r.data) == 0 {
			return nil, malformed("truncated CBOR")
		}
		if r.data[0] == 0xFF {
			r.data = r.data[1:]
			break
		}
		var err error
		switch major {
		case 4:
			list, err = r.element(list, depth)
		case 5:
			err = r.entry(object, depth)
		default:
			if r.data[0]>>5 != major || r.data[0]&31 == 31 {
				return nil, malformed("invalid CBOR string chunk")
			}
			var chunk any
			chunk, err = r.item(depth + 1)
			switch part := chunk.(type) {
			case []byte:
				joined = append(joined, part...)
			case string:
				joined = append(joined, part...)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	switch major {
	case 2:
		return joined, nil
	case 3:
		return string(joined), nil
	case 4:
		return list, nil
	}
	return object, nil
}

// assertionLabel strips the "__2" style suffix that numbers repeated assertions.
func assertionLabel(label string) string {
	base, number, found := strings.Cut(label, "__")
	if found && number != "" && strings.Trim(number, "0123456789") == "" {
		return base
	}
	return label
}
