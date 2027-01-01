package runtime

// Reads the start entries of macOS: launch agents, launch daemons and the list
// of login items.

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/plist"
)

// launchEntry reads what launchd would start.
func launchEntry(data []byte) (e startEntry, err error) {
	value, err := plist.Parse(data)
	dict, ok := value.(map[string]any)
	if err != nil || !ok {
		return e, plist.ErrFormat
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
	value, err := plist.Parse(data)
	archive, ok := value.(map[string]any)
	objects, hasObjects := archive["$objects"].([]any)
	if err != nil || !ok || !hasObjects {
		return nil, plist.ErrFormat
	}
	follow := func(v any) any {
		if link, ok := v.(plist.Link); ok && uint64(link) < uint64(len(objects)) {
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
