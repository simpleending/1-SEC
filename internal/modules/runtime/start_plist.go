package runtime

// Reads the start entries of macOS: launch agents, launch daemons and the list
// of login items. Both forms of property lists are read here, without a helper.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	maxPlistDepth = 32
	maxPlistItems = 200000
)

var errPlist = errors.New("not a readable property list")

// plistLink is a reference to another object, used by archives.
type plistLink uint64

func parsePlist(data []byte) (value any, err error) {
	defer func() {
		if recover() != nil { // a damaged file may point anywhere
			value, err = nil, errPlist
		}
	}()
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	items := 0
	for {
		token, err := d.Token()
		if err != nil {
			return nil, errPlist
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local != "plist" {
			return plistElement(d, start, 0, &items)
		}
	}
}

func plistElement(d *xml.Decoder, start xml.StartElement, depth int, items *int) (any, error) {
	if *items++; depth > maxPlistDepth || *items > maxPlistItems {
		return nil, errPlist
	}
	switch start.Name.Local {
	case "dict", "array":
		dict, list, key := map[string]any{}, []any{}, ""
		for {
			token, err := d.Token()
			if err != nil {
				return nil, errPlist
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
						return nil, errPlist
					}
					continue
				}
				value, err := plistElement(d, t, depth+1, items)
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
		return nil, errPlist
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

type binaryPlist struct {
	data             []byte
	offsets          []uint64
	refBytes, budget int
}

func bigEndian(b []byte) (n uint64) {
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

func parseBinaryPlist(data []byte) (any, error) {
	if len(data) < 40 {
		return nil, errPlist
	}
	end := data[len(data)-32:]
	offsetBytes, refBytes := int(end[6]), int(end[7])
	count, top, table := binary.BigEndian.Uint64(end[8:]), binary.BigEndian.Uint64(end[16:]), binary.BigEndian.Uint64(end[24:])
	if offsetBytes < 1 || offsetBytes > 8 || refBytes < 1 || refBytes > 8 || count > maxPlistItems || table > uint64(len(data)) || top >= count ||
		count*uint64(offsetBytes) > uint64(len(data))-table { // #nosec G115 -- small and positive
		return nil, errPlist
	}
	p := &binaryPlist{data: data, refBytes: refBytes, budget: maxPlistItems}
	for i := range int(count) { // #nosec G115 -- bounded above
		at := int(table) + i*offsetBytes // #nosec G115 -- bounded above
		p.offsets = append(p.offsets, bigEndian(data[at:at+offsetBytes]))
	}
	return p.object(top, 0)
}

func (p *binaryPlist) object(ref uint64, depth int) (any, error) {
	if p.budget--; p.budget < 0 || depth > maxPlistDepth || ref >= uint64(len(p.offsets)) || p.offsets[ref] >= uint64(len(p.data)) {
		return nil, errPlist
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
			return nil, errPlist
		}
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
		return plistLink(bigEndian(p.data[at : at+low+1])), nil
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
	return nil, errPlist
}

// launchEntry reads what launchd would start.
func launchEntry(data []byte) (e startEntry, err error) {
	value, err := parsePlist(data)
	dict, ok := value.(map[string]any)
	if err != nil || !ok {
		return e, errPlist
	}
	text := func(key string) string { s, _ := dict[key].(string); return s }
	e.name, e.program, e.account = text("Label"), text("Program"), text("UserName")
	var command []string
	if list, ok := dict["ProgramArguments"].([]any); ok {
		for i, a := range list {
			part := fmt.Sprint(a)
			if i == 0 && e.program == "" {
				e.program = part
			}
			if strings.ContainsAny(part, " \t") && i == 0 {
				part = `"` + part + `"`
			}
			command = append(command, part)
		}
	}
	e.lines = append(e.lines, startLine{text: "starts " + cmp.Or(strings.Join(command, " "), e.program), command: cmp.Or(strings.Join(command, " "), e.program)})
	if variables, ok := dict["EnvironmentVariables"].(map[string]any); ok {
		for name, value := range variables {
			l := startLine{text: name + "=" + fmt.Sprint(value)}
			if gradeLoadPath(l.text) > 0 {
				l.command = l.text
			}
			e.lines = append(e.lines, l)
		}
		slices.SortFunc(e.lines[1:], func(a, b startLine) int { return strings.Compare(a.text, b.text) })
	}
	// When it starts. The values can be lists, which print in a fixed order.
	for _, key := range []string{"RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "WatchPaths", "QueueDirectories", "StartOnMount", "Disabled", "Sockets", "MachServices"} {
		if value, set := dict[key]; set {
			e.lines = append(e.lines, startLine{text: fmt.Sprint(key, " ", value)})
		}
	}
	return e, nil
}

// addLaunchItems reads the folders of launchd. Those below /System are part of
// the sealed system disk and cannot be changed.
func (r *startFiles) addLaunchItems(list *startList) {
	for _, dir := range []string{"/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library/StartupItems"} {
		before := len(list.unread)
		r.launchFolder(list, dir, dir)
		if len(list.unread) == before {
			list.scopes[dir] = true
		}
	}
}

func personalLaunchItems(one *startFiles, list *startList, home, scope string) {
	one.launchFolder(list, home+"/Library/LaunchAgents", scope)
}

func (r *startFiles) launchFolder(list *startList, dir, scope string) {
	personal, most := r.home != "", maxStartFiles
	if personal {
		most = maxHomeFiles
	}
	real, _, mine, err := r.own(r.at(dir))
	var entries []os.DirEntry
	if err == nil && mine {
		entries, err = os.ReadDir(real)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil || len(entries) > most:
		list.unread = append(list.unread, dir)
		return
	case !mine:
		r.foreign(list, startPlace{place: placeLaunch, kind: "startup_item"}, dir, scope)
		return
	}
	list.folders[dir] = true
	for _, d := range entries {
		if !strings.HasSuffix(d.Name(), ".plist") {
			continue
		}
		path := dir + "/" + d.Name()
		real, info, mine, err := r.own(r.at(path))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if !mine {
			r.foreign(list, startPlace{place: placeLaunch, kind: "startup_item"}, path, scope)
			continue
		}
		data, err := readSame(real, info, maxStartFile)
		if err != nil {
			list.unread = append(list.unread, path)
			continue
		}
		e, err := launchEntry(data)
		if err != nil {
			continue // launchd cannot read it either
		}
		e.kind, e.place, e.scope, e.path, e.file = "startup_item", placeLaunch, scope, path, path
		e.owner, e.personal = r.owner(r.at(path), info), personal
		e.loose = info.Mode().Perm()&0o002 != 0 && os.PathSeparator == '/'
		if e.account == "" && dir == "/Library/LaunchDaemons" {
			e.account = "root"
		}
		list.entries = append(list.entries, e)
	}
}

// itemRecords reads the archive in which macOS keeps login items and the
// programs that may run in the background.
func itemRecords(data []byte) ([]startEntry, error) {
	value, err := parsePlist(data)
	archive, ok := value.(map[string]any)
	objects, hasObjects := archive["$objects"].([]any)
	if err != nil || !ok || !hasObjects {
		return nil, errPlist
	}
	follow := func(v any) any {
		if link, ok := v.(plistLink); ok && uint64(link) < uint64(len(objects)) {
			return objects[link]
		}
		return v
	}
	text := func(record map[string]any, key string) string {
		v := follow(record[key])
		if url, ok := v.(map[string]any); ok { // an address is an object of its own
			v = follow(url["NS.relative"])
		}
		s, _ := v.(string)
		return strings.TrimPrefix(s, "$null")
	}
	var entries []startEntry
	for _, o := range objects {
		record, ok := o.(map[string]any)
		if !ok || record["identifier"] == nil || record["disposition"] == nil {
			continue
		}
		name := cmp.Or(text(record, "identifier"), text(record, "name"))
		target := cmp.Or(text(record, "executablePath"), strings.TrimPrefix(text(record, "url"), "file://"))
		if name == "" || strings.HasSuffix(target, ".plist") || target == "" {
			continue // launch items are read from their own folders
		}
		kind, _ := record["type"].(int64)
		if kind&^0x10000 == 0x20 { // only the name of a maker
			continue
		}
		entries = append(entries, startEntry{name: name, program: target, lines: []startLine{{text: "starts " + target, command: `"` + target + `"`}}})
	}
	return entries, nil
}

var itemStore = regexp.MustCompile(`^BackgroundItems-v(\d+)\.btm$`)

// addLoginItems reads the newest list. Without the right to read it, the
// status names it.
func (r *startFiles) addLoginItems(list *startList) {
	const folder = "/var/db/com.apple.backgroundtaskmanagement"
	scope := "login items"
	files, err := os.ReadDir(r.at(folder))
	if errors.Is(err, fs.ErrNotExist) {
		return // before macOS 13
	}
	newest, name := -1, ""
	for _, f := range files {
		if m := itemStore.FindStringSubmatch(f.Name()); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > newest {
				newest, name = n, f.Name()
			}
		}
	}
	var items []startEntry
	if err == nil && name != "" {
		var data []byte
		if data, err = readBounded(r.at(filepath.ToSlash(filepath.Join(folder, name))), 32<<20); err == nil {
			items, err = itemRecords(data)
		}
	}
	if err != nil || name == "" {
		list.unread = append(list.unread, scope)
		return
	}
	for _, e := range items {
		e.kind, e.place, e.scope, e.path, e.file = "startup_item", placeLoginItem, scope, scope, e.program
		list.entries = append(list.entries, e)
	}
	list.scopes[scope] = true
}
