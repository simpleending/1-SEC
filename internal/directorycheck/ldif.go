package directorycheck

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxExport = 1 << 30
	maxValue  = 16 << 20
	maxValues = 100000 // of one entry
)

// ReadExport reads an LDIF file (RFC 2849) as ldapsearch and ldifde write it.
func ReadExport(path string) (*Directory, error) {
	f, err := os.Open(path) // #nosec G304 -- the user named the file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLDIF(f, plain(path))
}

func readLDIF(r io.Reader, source string) (*Directory, error) {
	data, err := core.ReadBoundedResponse(r, maxExport)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", source, err)
	}
	data = asUTF8(data)
	d := newDirectory(source)
	d.accessWhy = "the file does not hold nTSecurityDescriptor"
	entry, line, values, entries, broken, outside := (*Entry)(nil), []byte(nil), 0, 0, 0, 0
	ended := "" // why the search stopped early
	more := true
	flush := func() { // ends a line
		if len(line) == 0 {
			return
		}
		name, value, kind, err := splitLine(line)
		line = nil
		switch {
		case err != nil:
			broken++
		case kind == '<':
			outside++ // a file or address, which is never opened
		case strings.EqualFold(name, "dn"):
			entry, values = &Entry{DN: string(value), Attrs: map[string][][]byte{}}, 0
		case entry == nil && strings.EqualFold(name, "result"): // ldapsearch ends with it; 0 is good
			if code, _, _ := strings.Cut(string(value), " "); code != "0" {
				ended = plain(string(value))
			}
		case entry == nil: // version: 1
		case strings.EqualFold(name, "changetype") && !strings.EqualFold(string(value), "add"):
			entry = nil // a change and no state
		case values >= maxValues:
			entry.Partial = true
		default:
			values++
			entry.add(name, value)
		}
	}
	for more && len(data) > 0 {
		next, rest, _ := bytes.Cut(data, []byte("\n"))
		data = rest
		next = bytes.TrimSuffix(next, []byte("\r"))
		if len(next) > 0 && next[0] == ' ' { // goes on with the line before
			if len(line) > 0 && len(line)+len(next) <= maxValue {
				line = append(line, next[1:]...)
			} else if len(line) > 0 {
				return nil, fmt.Errorf("%s holds a value of more than %d MiB", source, maxValue>>20)
			}
			continue
		}
		flush()
		switch {
		case len(next) == 0:
			if entry != nil {
				entries++
				more = d.add(entry)
				entry = nil
			}
		case next[0] == '#':
			line = nil
		case len(next) > maxValue:
			return nil, fmt.Errorf("%s holds a value of more than %d MiB", source, maxValue>>20)
		default:
			line = bytes.Clone(next)
		}
	}
	flush()
	if entry != nil && more {
		entries++
		d.add(entry)
	}
	if entries == 0 {
		return nil, fmt.Errorf("%s holds no entry in LDIF form", source)
	}
	if broken > 0 {
		d.cut = true
		d.Notes = append(d.Notes, fmt.Sprintf("%d lines are not in LDIF form and were left out", broken))
	}
	if ended != "" {
		d.cut = true
		d.Notes = append(d.Notes, "the search that wrote the file did not read everything: "+ended)
	}
	if outside > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("%d values stand in other files or addresses, which are not opened", outside))
	}
	if !d.active {
		d.Notes = append(d.Notes, "the file does not hold the entry of an Active Directory domain")
		// The accounts can still be judged when they look like those of Windows.
		for _, a := range d.accounts {
			d.active = d.active || a.flagsKnown
		}
	}
	return d, nil
}

func splitLine(line []byte) (name string, value []byte, kind byte, err error) {
	before, after, ok := bytes.Cut(line, []byte(":"))
	if !ok || len(before) == 0 || len(before) > 256 {
		return "", nil, 0, errors.New("no name")
	}
	if len(after) > 0 && (after[0] == ':' || after[0] == '<') {
		kind, after = after[0], after[1:]
	}
	value = bytes.TrimLeft(after, " ")
	if kind == ':' {
		value, err = base64.StdEncoding.AppendDecode(nil, bytes.TrimSpace(value))
	}
	return string(before), value, kind, err
}

// asUTF8 reads the form that ldifde -u writes.
func asUTF8(data []byte) []byte {
	if rest, ok := bytes.CutPrefix(data, []byte{0xef, 0xbb, 0xbf}); ok {
		return rest
	}
	little := bytes.HasPrefix(data, []byte{0xff, 0xfe})
	if !little && !bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		return data
	}
	data = data[2:]
	units := make([]uint16, len(data)/2)
	for i := range units {
		a, b := uint16(data[2*i]), uint16(data[2*i+1])
		if little {
			a, b = b, a
		}
		units[i] = a<<8 | b
	}
	return []byte(string(utf16.Decode(units)))
}
