package exposure

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// RPM keeps its packages in one of three files. Each of them holds the same
// header for every package, and only the wrapping differs:
//
//	rpmdb.sqlite  https://www.sqlite.org/fileformat2.html, table Packages
//	Packages.db   the "ndb" form of SUSE, lib/backend/ndb/rpmpkg.c of rpm
//	Packages      Berkeley DB, lib/backend/bdb_ro.cc of rpm
//
// The readers only read. A file can be made by an attacker, so every offset is
// checked and no reader looks at more pages than the file has.
const (
	maxRPMDatabase = 1 << 30
	maxRPMHeader   = 64 << 20 // one package with the names of all its files
	maxRPMText     = 1024     // a name or a version
)

// rpmDatabases lists the files in the order in which rpm itself moved on. An
// older file can stay behind when a system changes to a newer one.
var rpmDatabases = []string{"rpmdb.sqlite", "Packages.db", "Packages"}

var (
	errRPMDamaged = errors.New("the RPM database is damaged")
	errRPMForm    = errors.New("the RPM database has a form that is not known here")
)

// rpmPackages is what a database says.
type rpmPackages struct {
	text   strings.Builder // one line for each package, as RPMQueryFormat plus the module
	broken int             // records that could not be read
	// files holds the checksums of packages of a language that RPM brought.
	files map[string]string
}

// readRPM reads any of the three forms.
func readRPM(r io.ReaderAt, size int64) (*rpmPackages, error) {
	head := make([]byte, 100)
	if _, err := r.ReadAt(head, 0); err != nil {
		return nil, errRPMDamaged
	}
	out := &rpmPackages{files: map[string]string{}}
	n := 0
	each := func(blob []byte) error {
		if n++; n > maxComponents {
			return fmt.Errorf("the RPM database holds more than %d packages", maxComponents)
		}
		if !out.add(blob) {
			out.broken++
		}
		return nil
	}
	var err error
	switch {
	case bytes.HasPrefix(head, []byte("SQLite format 3\x00")):
		err = out.sqlite(r, size, head, each)
	case bytes.HasPrefix(head, []byte("RpmP")):
		err = out.ndb(r, size, head, each)
	case binary.LittleEndian.Uint32(head[12:]) == berkeleyHash:
		err = out.berkeley(r, size, head, binary.LittleEndian, each)
	case binary.BigEndian.Uint32(head[12:]) == berkeleyHash:
		err = out.berkeley(r, size, head, binary.BigEndian, each)
	default:
		err = errRPMForm
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// --- the header of one package ---

const (
	rpmName       = 1000
	rpmVersionTag = 1001
	rpmRelease    = 1002
	rpmEpoch      = 1003
	rpmArch       = 1022
	rpmDigests    = 1035
	rpmSourceFile = 1044
	rpmDirIndexes = 1116
	rpmBaseNames  = 1117
	rpmDirNames   = 1118
	rpmModule     = 5096
)

// rpmHeader is a list of entries with a tag, a type, an offset and a count,
// and the data behind it. All numbers are big-endian.
type rpmHeader struct {
	entries map[uint32][]byte // the 16 bytes of an entry
	data    []byte
}

func parseRPMHeader(blob []byte) (h rpmHeader, ok bool) {
	if len(blob) < 8 {
		return h, false
	}
	count, size := int64(binary.BigEndian.Uint32(blob)), int64(binary.BigEndian.Uint32(blob[4:]))
	if count == 0 || count > 65536 || 8+count*16+size > int64(len(blob)) {
		return h, false
	}
	h.entries = map[uint32][]byte{}
	for i := int64(0); i < count; i++ {
		e := blob[8+i*16 : 24+i*16]
		if tag := binary.BigEndian.Uint32(e); h.entries[tag] == nil {
			h.entries[tag] = e
		}
	}
	h.data = blob[8+count*16 : 8+count*16+size]
	return h, true
}

// value gives the data from the start of an entry on, and the count of values.
func (h rpmHeader) value(tag uint32, kinds ...uint32) ([]byte, int) {
	e := h.entries[tag]
	if e == nil {
		return nil, 0
	}
	kind, offset, count := binary.BigEndian.Uint32(e[4:]), int64(binary.BigEndian.Uint32(e[8:])), int64(binary.BigEndian.Uint32(e[12:]))
	for _, k := range kinds {
		// Every value takes one byte at least.
		if k == kind && offset < int64(len(h.data)) && count <= int64(len(h.data))-offset {
			return h.data[offset:], int(count)
		}
	}
	return nil, 0
}

func (h rpmHeader) text(tag uint32) string {
	data, _ := h.value(tag, 6, 9)
	if end := bytes.IndexByte(data[:min(len(data), maxRPMText)], 0); end >= 0 {
		return string(data[:end])
	}
	return ""
}

func (h rpmHeader) list(tag uint32) []string {
	data, count := h.value(tag, 6, 8)
	if count > 1<<20 {
		return nil // no package has a million files
	}
	out := make([]string, 0, count)
	for range count {
		end := bytes.IndexByte(data, 0)
		if end < 0 {
			return nil
		}
		out = append(out, string(data[:end]))
		data = data[end+1:]
	}
	return out
}

func (h rpmHeader) numbers(tag uint32) []uint32 {
	data, count := h.value(tag, 4)
	if count > len(data)/4 {
		return nil
	}
	out := make([]uint32, count)
	for i := range out {
		out[i] = binary.BigEndian.Uint32(data[i*4:])
	}
	return out
}

func (p *rpmPackages) add(blob []byte) bool {
	h, ok := parseRPMHeader(blob)
	if !ok {
		return false
	}
	epoch := "0"
	if e := h.numbers(rpmEpoch); len(e) > 0 {
		epoch = fmt.Sprint(e[0])
	}
	line := strings.Join([]string{h.text(rpmName), epoch, h.text(rpmVersionTag), h.text(rpmRelease), h.text(rpmArch), h.text(rpmSourceFile), h.text(rpmModule)}, "\t")
	if strings.Count(line, "\t") != 6 || strings.ContainsAny(line, "\r\n") || h.text(rpmName) == "" || h.text(rpmVersionTag) == "" || h.text(rpmRelease) == "" {
		return false
	}
	p.text.WriteString(line + "\n")
	names, dirs, index, sums := h.list(rpmBaseNames), h.list(rpmDirNames), h.numbers(rpmDirIndexes), h.list(rpmDigests)
	if len(names) != len(index) || len(names) != len(sums) {
		return true // a package without files, or an old one that lists them in another way
	}
	for i, name := range names {
		if int64(index[i]) >= int64(len(dirs)) || sums[i] == "" {
			continue
		}
		if file := strings.TrimPrefix(dirs[index[i]]+name, "/"); languageFile(file) {
			p.files[file] = strings.ToLower(sums[i])
		}
	}
	return true
}

// --- SQLite ---

// sqliteFile reads the tables of an SQLite file, and no index, free page or
// query. Each page of a sound file belongs to one place, so a reader that
// needs more pages than there are is going round in a circle.
type sqliteFile struct {
	r            io.ReaderAt
	size, usable int
	pages, left  int64
	spare        []byte
}

func (s *sqliteFile) read(n uint32, buf []byte) error {
	if s.left--; n == 0 || int64(n) > s.pages || s.left < 0 {
		return errRPMDamaged
	}
	if _, err := s.r.ReadAt(buf, (int64(n)-1)*int64(s.size)); err != nil && err != io.EOF {
		return errRPMDamaged
	}
	return nil
}

func (p *rpmPackages) sqlite(r io.ReaderAt, size int64, head []byte, each func([]byte) error) error {
	s := &sqliteFile{r: r, size: int(binary.BigEndian.Uint16(head[16:]))}
	if s.size == 1 {
		s.size = 65536
	}
	if s.size < 512 || s.size&(s.size-1) != 0 || s.size-int(head[20]) < 480 {
		return errRPMDamaged
	}
	if encoding := binary.BigEndian.Uint32(head[56:]); encoding > 1 {
		return errRPMForm // the text is not UTF-8
	}
	s.usable, s.pages, s.spare = s.size-int(head[20]), size/int64(s.size), make([]byte, s.size)
	s.left = s.pages + 1
	root := uint32(0)
	err := s.walk(1, 0, func(record []byte) error {
		c := sqliteColumns(record)
		// type, name, tbl_name, rootpage, sql
		if len(c) >= 4 && string(c[0].data) == "table" && string(c[1].data) == "Packages" {
			root = uint32(c[3].number()) // #nosec G115 -- read checks that the page exists
		}
		return nil
	}, func() {})
	if err != nil {
		return err
	}
	if root == 0 {
		return errors.New("the RPM database has no table of packages")
	}
	return s.walk(root, 0, func(record []byte) error {
		c := sqliteColumns(record) // hnum, blob
		if len(c) < 2 || c[1].kind < 12 {
			p.broken++
			return nil
		}
		return each(c[1].data)
	}, func() { p.broken++ })
}

// walk visits every row of a table. The record is only valid during the call.
func (s *sqliteFile) walk(page uint32, depth int, row func([]byte) error, broken func()) error {
	if depth > 20 {
		return errRPMDamaged
	}
	buf := make([]byte, s.size)
	if err := s.read(page, buf); err != nil {
		return err
	}
	head := 0
	if page == 1 {
		head = 100 // behind the header of the file
	}
	inner := buf[head] == 5
	if !inner && buf[head] != 13 {
		return errRPMDamaged
	}
	count, cells := int(binary.BigEndian.Uint16(buf[head+3:])), head+8
	if inner {
		cells += 4
	}
	if cells+2*count > s.usable {
		return errRPMDamaged
	}
	for i := range count {
		at := int(binary.BigEndian.Uint16(buf[cells+2*i:]))
		if at < cells+2*count || at+4 > s.usable {
			return errRPMDamaged
		}
		if inner {
			if err := s.walk(binary.BigEndian.Uint32(buf[at:]), depth+1, row, broken); err != nil {
				return err
			}
			continue
		}
		record, ok := s.record(buf[at:s.usable])
		if !ok {
			broken()
			continue
		}
		if err := row(record); err != nil {
			return err
		}
	}
	if inner {
		return s.walk(binary.BigEndian.Uint32(buf[head+8:]), depth+1, row, broken)
	}
	return nil
}

// record puts one row together. What does not fit into its page goes on in a
// chain of other pages.
func (s *sqliteFile) record(cell []byte) ([]byte, bool) {
	size, n := sqliteNumber(cell)
	_, m := sqliteNumber(cell[n:])
	cell = cell[n+m:]
	if n == 0 || m == 0 || size > maxRPMHeader+1024 {
		return nil, false
	}
	total, here := int(size), int(size) // #nosec G115 -- at most maxRPMHeader
	if most := s.usable - 35; total > most {
		least := (s.usable-12)*32/255 - 23
		if here = least + (total-least)%(s.usable-4); here > most {
			here = least
		}
	}
	if here > len(cell) {
		return nil, false
	}
	if here == total {
		return cell[:here], true
	}
	if here+4 > len(cell) {
		return nil, false
	}
	out, next := append([]byte(nil), cell[:here]...), binary.BigEndian.Uint32(cell[here:])
	for len(out) < total {
		if s.read(next, s.spare) != nil {
			return nil, false
		}
		next = binary.BigEndian.Uint32(s.spare)
		out = append(out, s.spare[4:min(s.usable, 4+total-len(out))]...)
	}
	return out, true
}

// sqliteNumber reads a number of one to nine bytes. The length is 0 when the
// number is cut off.
func sqliteNumber(b []byte) (value uint64, length int) {
	for i := 0; i < len(b) && i < 9; i++ {
		if i == 8 {
			return value<<8 | uint64(b[i]), 9
		}
		value = value<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

type sqliteValue struct {
	kind uint64
	data []byte
}

func (v sqliteValue) number() (n uint64) {
	if v.kind == 9 {
		return 1
	}
	if v.kind > 6 {
		return 0
	}
	for _, b := range v.data {
		n = n<<8 | uint64(b)
	}
	return n
}

// sqliteColumns cuts a record into its values, or gives nil.
func sqliteColumns(record []byte) (out []sqliteValue) {
	head, n := sqliteNumber(record)
	if n == 0 || head < uint64(n) || head > uint64(len(record)) || head > 256 { // #nosec G115 -- n is at most 9
		return nil
	}
	kinds, data := record[n:head], record[head:]
	for len(kinds) > 0 {
		kind, n := sqliteNumber(kinds)
		if n == 0 {
			return nil
		}
		kinds = kinds[n:]
		size := uint64(0)
		switch {
		case kind <= 4:
			size = kind
		case kind == 5:
			size = 6
		case kind <= 7:
			size = 8
		case kind == 10 || kind == 11:
			return nil
		case kind >= 12:
			size = (kind - 12) / 2
		}
		if size > uint64(len(data)) {
			return nil
		}
		out = append(out, sqliteValue{kind, data[:size]})
		data = data[size:]
	}
	return out
}

// sqliteLogPending says whether a write-ahead log holds finished changes that
// may not be in the database yet. rpm empties the log when its last writer ends.
func sqliteLogPending(r io.ReaderAt, size int64) bool {
	head := make([]byte, 32)
	if _, err := r.ReadAt(head, 0); err != nil || binary.BigEndian.Uint32(head)&^1 != 0x377f0682 {
		return false
	}
	page := int64(binary.BigEndian.Uint32(head[8:]))
	if page < 512 || page > 65536 {
		return false
	}
	frame := make([]byte, 24)
	for at := int64(32); at+24+page <= size; at += 24 + page {
		if _, err := r.ReadAt(frame, at); err != nil || !bytes.Equal(frame[8:16], head[16:24]) {
			return false // the rest is left over from an older log
		}
		if binary.BigEndian.Uint32(frame[4:]) != 0 { // the end of a change
			return true
		}
	}
	return false
}

// --- ndb ---

func (p *rpmPackages) ndb(r io.ReaderAt, size int64, head []byte, each func([]byte) error) error {
	const page, block = 4096, 16
	if binary.LittleEndian.Uint32(head[4:]) != 0 {
		return errRPMForm
	}
	slots := int64(binary.LittleEndian.Uint32(head[12:])) * page
	if slots == 0 || slots > size {
		return errRPMDamaged
	}
	buf, blob, left := make([]byte, page), []byte(nil), size
	for at := int64(0); at < slots; at += page {
		if _, err := r.ReadAt(buf, at); err != nil && err != io.EOF {
			return errRPMDamaged
		}
		slot := buf
		if at == 0 {
			slot = buf[2*block:] // the header of the file
		}
		for ; len(slot) > 0; slot = slot[block:] {
			if string(slot[:4]) != "Slot" {
				return errRPMDamaged
			}
			index, from, blocks := slot[4:8], int64(binary.LittleEndian.Uint32(slot[8:])), int64(binary.LittleEndian.Uint32(slot[12:]))
			if from == 0 {
				continue // free
			}
			length := blocks * block
			// 16 bytes stand before the header of a package and 12 behind it.
			if from*block < slots || length < 32 || from*block+length > size || length > maxRPMHeader {
				p.broken++
				continue
			}
			if left -= length; left < 0 {
				return errRPMDamaged // two packages in one place
			}
			if int64(cap(blob)) < length {
				blob = make([]byte, length)
			}
			blob = blob[:length]
			if _, err := r.ReadAt(blob, from*block); err != nil && err != io.EOF {
				return errRPMDamaged
			}
			n := int64(binary.LittleEndian.Uint32(blob[12:]))
			if string(blob[:4]) != "BlbS" || !bytes.Equal(blob[4:8], index) || n > length-28 || string(blob[length-4:]) != "BlbE" {
				p.broken++
				continue
			}
			if err := each(blob[16 : 16+n]); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- Berkeley DB ---

const berkeleyHash = 0x00061561

// berkeley reads the hash table of older systems page by page. The order of
// the packages does not matter, so the buckets are not followed.
func (p *rpmPackages) berkeley(r io.ReaderAt, size int64, head []byte, order binary.ByteOrder, each func([]byte) error) error {
	version, page, last := order.Uint32(head[16:]), int64(order.Uint32(head[20:])), int64(order.Uint32(head[32:]))
	if version < 8 || version > 10 || head[24] != 0 { // head[24] is set when the file is encrypted
		return errRPMForm
	}
	if page < 512 || page > 65536 || page&(page-1) != 0 || (last+1)*page > size {
		return errRPMDamaged
	}
	buf, spare, left := make([]byte, page), make([]byte, page), last
	long := func(next uint32, length int64) ([]byte, bool) {
		if length > maxRPMHeader {
			return nil, false
		}
		var out []byte
		for int64(len(out)) < length {
			if left--; next == 0 || int64(next) > last || left < 0 {
				return nil, false
			}
			if _, err := r.ReadAt(spare, int64(next)*page); err != nil && err != io.EOF {
				return nil, false
			}
			n := int64(order.Uint16(spare[22:]))
			if spare[25] != 7 || n == 0 || 26+n > page || n > length-int64(len(out)) {
				return nil, false
			}
			out, next = append(out, spare[26:26+n]...), order.Uint32(spare[16:])
		}
		return out, true
	}
	for number := int64(1); number <= last; number++ {
		if _, err := r.ReadAt(buf, number*page); err != nil && err != io.EOF {
			return errRPMDamaged
		}
		if buf[25] != 13 && buf[25] != 2 {
			continue // not a page of the hash table
		}
		count := int64(order.Uint16(buf[20:]))
		if 26+2*count > page {
			return errRPMDamaged
		}
		for i := int64(1); i < count; i += 2 { // a key, then its value below it
			end, from := int64(order.Uint16(buf[24+2*i:])), int64(order.Uint16(buf[26+2*i:]))
			if from < 26+2*count || from >= end || end > page {
				p.broken++
				continue
			}
			item := buf[from:end]
			switch {
			case item[0] == 1 && len(item) <= 17: // the count of packages
			case item[0] == 1:
				if err := each(item[1:]); err != nil {
					return err
				}
			case item[0] == 3 && len(item) == 12:
				blob, ok := long(order.Uint32(item[4:]), int64(order.Uint32(item[8:])))
				if !ok {
					p.broken++
				} else if err := each(blob); err != nil {
					return err
				}
			default:
				p.broken++
			}
		}
	}
	return nil
}
