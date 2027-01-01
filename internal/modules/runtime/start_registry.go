package runtime

// The places of Windows where programs start by themselves. The registry and
// the disk are fields, so that tests can use made-up ones.

import (
	"cmp"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

// registryView reads the registry. Texts of a list are joined with blanks.
type registryView struct {
	values func(key string) (map[string]string, error)
	keys   func(key string) ([]string, error)
}

// windowsStarts reads all places of Windows.
type windowsStarts struct {
	reg     registryView
	people  func() map[string]string     // SID of each account: its folder
	hives   func() []string              // SIDs whose settings are loaded
	account func(sid string) string      // its name
	expand  func(text string) string     // %SystemRoot% and the like
	owner   func(path string) string     // account that owns a file
	wmi     func() ([]startEntry, error) // nil when it cannot be asked
	files   *startFiles                  // for key lists and PowerShell profiles
	system  string                       // C:\Windows
	shared  string                       // C:\ProgramData
	tasks   map[string]cachedStart
}

const windowsSettings = `SOFTWARE\Microsoft\Windows\CurrentVersion`

var (
	runKeys = []string{windowsSettings + `\Run`, windowsSettings + `\RunOnce`, windowsSettings + `\RunOnceEx`, windowsSettings + `\RunServices`,
		windowsSettings + `\Policies\Explorer\Run`}
	wowRunKeys = []string{`SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`, `SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`}
	machineNT  = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	control    = `HKLM\SYSTEM\CurrentControlSet\Control`

	// What Windows itself has in places where almost nothing else belongs.
	builtInStart = map[string]*regexp.Regexp{
		"shell":                   regexp.MustCompile(`(?i)^explorer\.exe$`),
		"userinit":                regexp.MustCompile(`(?i)^([a-z]:\\windows|%systemroot%)?\\?(system32\\)?userinit\.exe,?$`),
		"vmapplet":                regexp.MustCompile(`(?i)^systempropertiesperformance\.exe( /pagefile)?$`),
		"bootexecute":             regexp.MustCompile(`(?i)^(autocheck autochk( /?[\w*:\\?.]+)*|)$`),
		"security packages":       regexp.MustCompile(`(?i)^("?|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts)(\s+("?|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts|""))*$|^""$`),
		"authentication packages": regexp.MustCompile(`(?i)^msv1_0$`),
		"notification packages":   regexp.MustCompile(`(?i)^(scecli|rassfm|)(\s+(scecli|rassfm))*$`),
	}
)

func (w *windowsStarts) list() (startList, error) {
	list := newStartList()
	var top error
	fail := func(scope string, err error) bool {
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			list.scopes[scope] = true
			return false
		}
		list.unread = append(list.unread, scope)
		return true
	}
	// each adds the values of one key.
	each := func(scope, kind, place, key, account string, names ...string) error {
		values, err := w.reg.values(key)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		for name, value := range values {
			lower := strings.ToLower(name)
			if len(names) > 0 && !slices.Contains(names, lower) || strings.TrimSpace(value) == "" {
				continue
			}
			if known := builtInStart[lower]; known != nil && place != placeRunKey && known.MatchString(strings.TrimSpace(value)) {
				continue
			}
			list.entries = append(list.entries, startEntry{kind: kind, place: place, scope: scope, path: key, name: name, account: account,
				lines: []startLine{{text: value, command: value}}})
		}
		return nil
	}

	var errs []error
	for _, key := range append(slices.Clone(runKeys), wowRunKeys...) {
		errs = append(errs, each("run keys", "registry_run_key", placeRunKey, `HKLM\`+key, "each person who signs in"))
	}
	for _, parent := range []string{`HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`} {
		keys, _ := w.reg.keys(parent)
		for _, k := range keys {
			errs = append(errs, each("run keys", "registry_run_key", placeRunKey, parent+`\`+k, "each person who signs in", "stubpath"))
		}
	}
	top = errors.Join(top, errors.Join(errs...))
	fail("run keys", errors.Join(errs...))

	for _, sid := range w.hives() {
		scope, account := "settings of "+w.account(sid), w.account(sid)
		errs = nil
		for _, key := range runKeys {
			errs = append(errs, each(scope, "registry_run_key", placeRunKey, `HKU\`+sid+`\`+key, account))
		}
		errs = append(errs,
			each(scope, "startup_item", placeWinlogon, `HKU\`+sid+`\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, account, "shell", "userinit"),
			each(scope, "startup_item", placeWinlogon, `HKU\`+sid+`\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, account, "load", "run"),
			each(scope, "startup_item", placeWinlogon, `HKU\`+sid+`\Environment`, account, "userinitmprlogonscript"))
		fail(scope, errors.Join(errs...))
	}

	errs = []error{
		each("sign-in settings", "startup_item", placeWinlogon, machineNT+`\Winlogon`, "SYSTEM", "shell", "userinit", "taskman", "vmapplet", "appsetup"),
		each("sign-in settings", "startup_item", placeEveryProgram, machineNT+`\Windows`, "", "appinit_dlls"),
		each("sign-in settings", "startup_item", placeEveryProgram, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows`, "", "appinit_dlls"),
		each("sign-in settings", "startup_item", placeEveryProgram, control+`\Session Manager\AppCertDlls`, ""),
		each("sign-in settings", "startup_item", placeWinlogon, control+`\Session Manager`, "SYSTEM", "bootexecute"),
		each("sign-in settings", "startup_item", placeSignInLibrary, control+`\Lsa`, "SYSTEM", "security packages", "authentication packages", "notification packages"),
		each("sign-in settings", "startup_item", placeSignInLibrary, control+`\Lsa\OSConfig`, "SYSTEM", "security packages"),
	}
	fail("sign-in settings", errors.Join(errs...))

	errs = nil
	for _, options := range []string{machineNT + `\Image File Execution Options`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`} {
		keys, err := w.reg.keys(options)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		for _, k := range keys {
			errs = append(errs, each("redirected programs", "startup_item", placeDebugger, options+`\`+k, "", "debugger", "verifierdlls"))
		}
	}
	exits, _ := w.reg.keys(machineNT + `\SilentProcessExit`)
	for _, k := range exits {
		errs = append(errs, each("redirected programs", "startup_item", placeDebugger, machineNT+`\SilentProcessExit\`+k, "", "monitorprocess"))
	}
	fail("redirected programs", errors.Join(errs...))

	w.services(&list, fail)
	w.taskFiles(&list)
	w.folders(&list, fail)
	if w.wmi != nil {
		entries, err := w.wmi()
		for _, e := range entries {
			e.kind, e.place, e.scope, e.path, e.account = "wmi_subscription", placeWMI, "WMI subscriptions", `root\subscription`, "SYSTEM"
			list.entries = append(list.entries, e)
		}
		fail("WMI subscriptions", err)
	}
	if top != nil && len(list.entries) == 0 {
		return list, top
	}
	return list, nil
}

const servicesKey = `HKLM\SYSTEM\CurrentControlSet\Services`

func (w *windowsStarts) services(list *startList, fail func(string, error) bool) {
	names, err := w.reg.keys(servicesKey)
	if fail("services", err) {
		return
	}
	for _, name := range names {
		key := servicesKey + `\` + name
		values, err := w.reg.values(key)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				delete(list.scopes, "services")
			}
			continue
		}
		v := map[string]string{}
		for k, value := range values {
			v[strings.ToLower(k)] = strings.TrimSpace(value)
		}
		kind := registryNumber(v["type"])
		// Windows makes a copy of some services for each sign-in, with a new name.
		if kind == 0 || kind&0x80 != 0 || v["imagepath"] == "" && kind&0x30 != 0 {
			continue
		}
		e := startEntry{kind: "persistence_created", place: placeService, scope: "services", path: key, account: cmp.Or(v["objectname"], "SYSTEM")}
		command := v["imagepath"]
		if kind&0x3 != 0 {
			e.place, e.account = placeDriver, "Windows kernel"
			command = cmp.Or(command, `system32\drivers\`+name+`.sys`)
		}
		e.lines = []startLine{{text: "starts " + command, command: command}}
		if parameters, err := w.reg.values(key + `\Parameters`); err == nil {
			for k, value := range parameters {
				if strings.EqualFold(k, "ServiceDll") && value != "" {
					e.program = value
					e.lines = append(e.lines, startLine{text: "library " + value, command: `"` + value + `"`})
				}
			}
		}
		if after := v["failurecommand"]; after != "" {
			e.lines = append(e.lines, startLine{text: "after a failure " + after, command: after})
		}
		list.entries = append(list.entries, e)
	}
}

// registryNumber reads a number as registryView writes it.
func registryNumber(s string) (n uint64) {
	for _, r := range s {
		if r < '0' || r > '9' || n > 1<<32 {
			return 0
		}
		n = n*10 + uint64(r-'0') // #nosec G115 -- a digit
	}
	return n
}

type taskXML struct {
	Actions struct {
		Exec []struct{ Command, Arguments string }
		Com  []struct{ ClassId, Data string } `xml:"ComHandler"`
	}
	Principals struct {
		Principal []struct{ UserId, GroupId, RunLevel string }
	}
	Triggers struct {
		Any []struct{ XMLName xml.Name } `xml:",any"`
	}
}

// parseTask reads a task as Windows keeps it. Times are left out, because
// Windows moves them all the time.
func parseTask(data []byte) (e startEntry, err error) {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		units := make([]uint16, (len(data)-2)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(data[2+2*i:])
		}
		data = []byte(string(utf16.Decode(units)))
	}
	text := string(data)
	if start := strings.Index(text, "?>"); start >= 0 && strings.HasPrefix(strings.TrimSpace(text), "<?xml") {
		text = text[start+2:] // it names a character set that is gone by now
	}
	var t taskXML
	if err := xml.Unmarshal([]byte(text), &t); err != nil {
		return e, err
	}
	for _, x := range t.Actions.Exec {
		command := strings.TrimSpace(x.Command)
		if strings.Contains(command, " ") && !strings.HasPrefix(command, `"`) {
			command = `"` + command + `"`
		}
		command = strings.TrimSpace(command + " " + strings.TrimSpace(x.Arguments))
		e.lines = append(e.lines, startLine{text: "starts " + command, command: command})
	}
	for _, c := range t.Actions.Com {
		e.lines = append(e.lines, startLine{text: "calls class " + c.ClassId})
	}
	for _, p := range t.Principals.Principal {
		e.account = cmp.Or(p.UserId, p.GroupId)
		if p.RunLevel == "HighestAvailable" {
			e.lines = append(e.lines, startLine{text: "with all rights of the account"})
		}
	}
	var when []string
	for _, trigger := range t.Triggers.Any {
		when = append(when, trigger.XMLName.Local)
	}
	slices.Sort(when)
	e.lines = append(e.lines, startLine{text: "when " + strings.Join(slices.Compact(when), " ")})
	return e, nil
}

func (w *windowsStarts) taskFiles(list *startList) {
	top, scope := filepath.Join(w.system, "System32", "Tasks"), "scheduled tasks"
	whole := true
	if w.tasks == nil {
		w.tasks = map[string]cachedStart{}
	}
	used := map[string]bool{}
	err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				whole = false
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		used[path] = true
		changed, number := w.files.change(path, info)
		c, kept := w.tasks[path]
		if !kept || changed == 0 || c.changed != changed || c.number != number || c.size != info.Size() {
			data, err := readBounded(path, maxStartFile)
			if err != nil {
				whole = false
				return nil
			}
			e, err := parseTask(data)
			if err != nil {
				return nil // Windows cannot run it either
			}
			c = cachedStart{size: info.Size(), changed: changed, number: number, lines: e.lines, accountNamed: e.account}
			w.tasks[path] = c
		}
		name, _ := filepath.Rel(top, path)
		e := startEntry{kind: "scheduled_task", place: placeTask, scope: scope, path: path, name: `\` + strings.ReplaceAll(name, "/", `\`), file: path, lines: c.lines, account: c.accountNamed}
		if strings.HasPrefix(e.account, "S-1-") {
			e.account = w.account(e.account)
		}
		list.entries = append(list.entries, e)
		return nil
	})
	for path := range w.tasks {
		if !used[path] {
			delete(w.tasks, path)
		}
	}
	if err != nil || !whole {
		list.unread = append(list.unread, scope)
		return
	}
	list.scopes[scope] = true
}

func (w *windowsStarts) folders(list *startList, fail func(string, error) bool) {
	const startup = `Microsoft\Windows\Start Menu\Programs\StartUp`
	type folder struct{ path, scope, account string }
	all := []folder{{filepath.Join(w.shared, filepath.FromSlash(strings.ReplaceAll(startup, `\`, "/"))), "startup folder", "each person who signs in"}}
	people := w.people()
	for sid, home := range people {
		all = append(all, folder{filepath.Join(home, "AppData", "Roaming", filepath.FromSlash(strings.ReplaceAll(startup, `\`, "/"))), "startup folder of " + w.account(sid), w.account(sid)})
	}
	for _, f := range all {
		entries, err := os.ReadDir(f.path)
		if fail(f.scope, err) {
			continue
		}
		for _, d := range entries {
			if d.IsDir() || strings.EqualFold(d.Name(), "desktop.ini") {
				continue
			}
			path := filepath.Join(f.path, d.Name())
			e := startEntry{kind: "startup_item", place: placeStartup, scope: f.scope, path: path, file: path, account: f.account, owner: w.owner(path), personal: f.scope != "startup folder"}
			data, err := readBounded(path, maxStartFile)
			if command, arguments, ok := parseShortcut(data); err == nil && ok {
				line := `"` + command + `"`
				if arguments != "" {
					line += " " + arguments
				}
				e.lines = []startLine{{text: "starts " + line, command: line}}
			} else {
				hash, err := hashFile(path)
				if err != nil {
					fail(f.scope, err)
					delete(list.scopes, f.scope)
					continue
				}
				e.program = path
				e.lines = []startLine{{text: "sha256 " + hash}}
			}
			list.entries = append(list.entries, e)
		}
	}
	// Key lists of the SSH server, and what PowerShell runs at each start.
	slash := filepath.ToSlash
	places := []startPlace{{place: placeKeys, kind: "startup_item", path: slash(w.shared) + "/ssh/administrators_authorized_keys", read: keyLine}}
	for _, shell := range []string{"/System32/WindowsPowerShell/v1.0", "/SysWOW64/WindowsPowerShell/v1.0"} {
		for _, profile := range []string{"/profile.ps1", "/Microsoft.PowerShell_profile.ps1"} {
			places = append(places, startPlace{place: placeShell, kind: "startup_item", path: slash(w.system) + shell + profile, read: shellLine})
		}
	}
	personal := []startPlace{{place: placeKeys, kind: "startup_item", path: "/.ssh/authorized_keys", read: keyLine}}
	for _, shell := range []string{"/Documents/WindowsPowerShell", "/Documents/PowerShell"} {
		for _, profile := range []string{"/profile.ps1", "/Microsoft.PowerShell_profile.ps1"} {
			personal = append(personal, startPlace{place: placeShell, kind: "startup_item", path: shell + profile, read: shellLine})
		}
	}
	w.files.homes = func(string) []string {
		var homes []string
		for _, home := range people {
			homes = append(homes, slash(home))
		}
		slices.Sort(homes)
		return slices.Compact(homes)
	}
	w.files.add(list, places, personal)
}

// parseShortcut reads the target of a Windows shortcut (MS-SHLLINK).
func parseShortcut(data []byte) (target, arguments string, ok bool) {
	defer func() {
		if recover() != nil { // a damaged file may point anywhere
			target, arguments, ok = "", "", false
		}
	}()
	if len(data) < 76 || binary.LittleEndian.Uint32(data) != 76 || binary.LittleEndian.Uint32(data[4:]) != 0x00021401 {
		return "", "", false
	}
	flags, at := binary.LittleEndian.Uint32(data[20:]), 76
	if flags&1 != 0 { // a list of folder items
		at += 2 + int(binary.LittleEndian.Uint16(data[at:]))
	}
	if flags&2 != 0 {
		info := data[at:]
		size := int(binary.LittleEndian.Uint32(info))
		if binary.LittleEndian.Uint32(info[8:])&1 != 0 {
			path := info[binary.LittleEndian.Uint32(info[16:]):]
			rest := info[binary.LittleEndian.Uint32(info[24:]):]
			target = zeroEnded(path) + zeroEnded(rest)
			if binary.LittleEndian.Uint32(info[4:]) >= 0x24 {
				target = zeroEnded16(info[binary.LittleEndian.Uint32(info[28:]):]) + zeroEnded16(info[binary.LittleEndian.Uint32(info[32:]):])
			}
		}
		at += size
	}
	texts := map[uint32]string{}
	for _, flag := range []uint32{4, 8, 0x10, 0x20, 0x40} { // name, relative path, folder, arguments, icon
		if flags&flag == 0 {
			continue
		}
		n := int(binary.LittleEndian.Uint16(data[at:]))
		at += 2
		if flags&0x80 != 0 {
			units := make([]uint16, n)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(data[at+2*i:])
			}
			texts[flag] = string(utf16.Decode(units))
			at += 2 * n
		} else {
			texts[flag] = string(data[at : at+n])
			at += n
		}
	}
	target = cmp.Or(target, texts[8])
	return target, texts[0x20], target != ""
}

func zeroEnded(data []byte) string {
	text, _, _ := strings.Cut(string(data), "\x00")
	return text
}

func zeroEnded16(data []byte) string {
	var units []uint16
	for i := 0; i+1 < len(data); i += 2 {
		unit := binary.LittleEndian.Uint16(data[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}

// fullProgram turns what a registry value names into a path on the disk.
func (w *windowsStarts) fullProgram(program string) string {
	p := w.expand(strings.TrimSuffix(strings.Trim(program, `" `), ","))
	p = strings.TrimPrefix(p, `\??\`)
	switch lower := strings.ToLower(p); {
	case strings.HasPrefix(lower, `\systemroot\`):
		p = w.system + p[len(`\systemroot`):]
	case strings.HasPrefix(lower, `system32\`), strings.HasPrefix(lower, `syswow64\`):
		p = w.system + `\` + p
	}
	candidates := []string{p}
	if !strings.ContainsAny(p, `\/`) {
		candidates = []string{w.system + `\System32\` + p, w.system + `\` + p, w.system + `\System32\drivers\` + p}
	}
	for _, c := range candidates {
		for _, ending := range []string{"", ".exe", ".dll", ".sys"} {
			if info, err := os.Stat(c + ending); err == nil && info.Mode().IsRegular() {
				return c + ending
			}
		}
	}
	return p
}
