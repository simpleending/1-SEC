// Package plist reads the property lists of macOS, in both their forms, without
// a helper. The files are untrusted: depth, number of values and their size are
// limited.
package plist

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	maxDepth = 32
	maxItems = 200000
	maxBytes = 16 << 20 // of texts and data that are named more than once
)

// ErrFormat is the answer to everything that is no property list.
var ErrFormat = errors.New("not a readable property list")

// Link is a reference to another object, used by archives.
type Link uint64

// Parse gives maps, lists, texts, whole numbers, true and false, bytes and Links.
func Parse(data []byte) (value any, err error) {
	defer func() {
		if recover() != nil { // a damaged file may point anywhere
			value, err = nil, ErrFormat
		}
	}()
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinary(data)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	items := 0
	for {
		token, err := d.Token()
		if err != nil {
			return nil, ErrFormat
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local != "plist" {
			return element(d, start, 0, &items)
		}
	}
}

func element(d *xml.Decoder, start xml.StartElement, depth int, items *int) (any, error) {
	if *items++; depth > maxDepth || *items > maxItems {
		return nil, ErrFormat
	}
	switch start.Name.Local {
	case "dict", "array":
		dict, list, key := map[string]any{}, []any{}, ""
		for {
			token, err := d.Token()
			if err != nil {
				return nil, ErrFormat
			}
			switch t := token.(type) {
			case xml.EndElement:
				if start.Name.Local == "dict" {
					return dict, nil
				}
				return list, nil
			case xml.StartElement:
				if t.Name.Local == "key" {
					if err := d.DecodeElement(&key, &t); err != nil {
						return nil, ErrFormat
					}
					continue
				}
				value, err := element(d, t, depth+1, items)
				if err != nil {
					return nil, err
				}
				dict[key] = value
				list = append(list, value)
			}
		}
	}
	var text string
	if err := d.DecodeElement(&text, &start); err != nil {
		return nil, ErrFormat
	}
	switch start.Name.Local {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "integer":
		n, err := strconv.ParseInt(strings.TrimSpace(text), 0, 64)
		return n, err
	case "data":
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		return raw, err
	}
	return text, nil
}

type binaryList struct {
	data             []byte
	offsets          []uint64
	refBytes, budget int
	room             int // bytes of texts and data that may still come
}

func bigEndian(b []byte) (n uint64) {
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

func parseBinary(data []byte) (any, error) {
	if len(data) < 40 {
		return nil, ErrFormat
	}
	end := data[len(data)-32:]
	offsetBytes, refBytes := int(end[6]), int(end[7])
	count, top, table := binary.BigEndian.Uint64(end[8:]), binary.BigEndian.Uint64(end[16:]), binary.BigEndian.Uint64(end[24:])
	if offsetBytes < 1 || offsetBytes > 8 || refBytes < 1 || refBytes > 8 || count > maxItems || table > uint64(len(data)) || top >= count ||
		count*uint64(offsetBytes) > uint64(len(data))-table { // #nosec G115 -- small and positive
		return nil, ErrFormat
	}
	p := &binaryList{data: data, refBytes: refBytes, budget: maxItems, room: maxBytes + len(data)}
	for i := range int(count) { // #nosec G115 -- bounded above
		at := int(table) + i*offsetBytes // #nosec G115 -- bounded above
		p.offsets = append(p.offsets, bigEndian(data[at:at+offsetBytes]))
	}
	return p.object(top, 0)
}

func (p *binaryList) object(ref uint64, depth int) (any, error) {
	if p.budget--; p.budget < 0 || depth > maxDepth || ref >= uint64(len(p.offsets)) || p.offsets[ref] >= uint64(len(p.data)) {
		return nil, ErrFormat
	}
	at := int(p.offsets[ref]) // #nosec G115 -- below the length of the data
	kind, low := p.data[at]>>4, int(p.data[at]&15)
	at++
	size := low
	if low == 15 && kind >= 4 && kind != 8 {
		n := 1 << (p.data[at] & 15)
		size = int(bigEndian(p.data[at+1 : at+1+n])) // #nosec G115 -- checked below
		at += 1 + n
		if size < 0 || size > len(p.data) {
			return nil, ErrFormat
		}
	}
	if kind >= 4 && kind <= 6 { // a list can name one text many times, and each gets a copy
		p.room -= size
	}
	if p.room < 0 || kind >= 10 && size > p.budget {
		return nil, ErrFormat
	}
	refs := func(n int) []uint64 {
		out := make([]uint64, n)
		for i := range out {
			out[i] = bigEndian(p.data[at+i*p.refBytes : at+(i+1)*p.refBytes])
		}
		return out
	}
	switch kind {
	case 0:
		return low == 9, nil
	case 1:
		return int64(bigEndian(p.data[at : at+1<<low])), nil // #nosec G115 -- a wrong number stays a number
	case 2, 3:
		return nil, nil // numbers with a fraction and dates play no part here
	case 4:
		return slices.Clone(p.data[at : at+size]), nil
	case 5:
		return string(p.data[at : at+size]), nil
	case 6:
		units := make([]uint16, size)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(p.data[at+2*i:])
		}
		return string(utf16.Decode(units)), nil
	case 8:
		return Link(bigEndian(p.data[at : at+low+1])), nil
	case 10, 12:
		list := []any{}
		for _, r := range refs(size) {
			value, err := p.object(r, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		return list, nil
	case 13:
		all, dict := refs(2*size), map[string]any{}
		for i := range size {
			key, err := p.object(all[i], depth+1)
			if err != nil {
				return nil, err
			}
			value, err := p.object(all[size+i], depth+1)
			if err != nil {
				return nil, err
			}
			if name, ok := key.(string); ok {
				dict[name] = value
			}
		}
		return dict, nil
	}
	return nil, ErrFormat
}
