package runtime

// Reads the start entries that are text files: on Linux all of them, on macOS
// cron, shell and SSH files. The root folder is a field, so that tests can use
// a folder of their own.

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxStartFile  = 1 << 20
	maxStartHomes = 1000
	maxStartFiles = 20000 // in one place
)

// startFiles reads the places below root.
type startFiles struct {
	root   string
	homes  func(root string) []string
	closed func(path string) bool // nil: a folder that nobody may enter
	owner  func(path string, info fs.FileInfo) string
	change func(path string, info fs.FileInfo) (int64, uint64) // time of the last change of any kind, and the file's number
	cache  map[string]cachedStart
	used   map[string]bool
}

type cachedStart struct {
	size         int64
	changed      int64
	number       uint64
	lines        []startLine
	accountNamed string
}

// startPlace is a folder or file that holds start entries.
type startPlace struct {
	place, kind, path string
	match             *regexp.Regexp // names that count; nil for all
	deep              bool           // one level of folders below counts too
	read              func(line string) startLine
	script            bool // the file itself is what starts
	links             bool // links in folders below switch an entry on
}

var (
	unitFolder  = regexp.MustCompile(`^(/etc|/usr/lib|/lib|/usr/local/lib)/systemd/|^/(root|home/[^/]+)/\.(config|local/share)/systemd/user/`)
	anyUnit     = regexp.MustCompile(`\.(service|timer|path|socket|mount|automount|conf)$`)
	desktopFile = regexp.MustCompile(`\.desktop$`)
	rulesFile   = regexp.MustCompile(`\.rules$`)
	confFile    = regexp.MustCompile(`\.conf$`)
	// What package managers and editors leave behind is not read by the system.
	leftOver = regexp.MustCompile(`(?i)(~|\.(dpkg-\w+|ucf-\w+|rpm(new|save|orig)|pac(new|save)|apk-new|sw[op]|bak|orig|tmp))$|^(\.placeholder|README.*|#.*#|\.#.*|\.dpkg-.*)$`)
)

func linuxStartPlaces() []startPlace {
	places := []startPlace{
		{place: placeCron, kind: "cron_job", path: "/etc/crontab", read: systemCronLine},
		{place: placeCron, kind: "cron_job", path: "/etc/anacrontab", read: anacronLine},
		{place: placeCron, kind: "cron_job", path: "/etc/cron.d", read: systemCronLine},
		{place: placeCron, kind: "cron_job", path: "/var/spool/cron", read: userCronLine},
		{place: placeCron, kind: "cron_job", path: "/var/spool/cron/crontabs", read: userCronLine},
		{place: placeAt, kind: "cron_job", path: "/var/spool/cron/atjobs", read: shellLine},
		{place: placeAt, kind: "cron_job", path: "/var/spool/at", read: shellLine},
	}
	for _, often := range []string{"hourly", "daily", "weekly", "monthly", "yearly"} {
		places = append(places, startPlace{place: placeCronScript, kind: "cron_job", path: "/etc/cron." + often, read: shellLine, script: true})
	}
	for _, dir := range []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
		"/etc/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user"} {
		places = append(places, startPlace{place: placeUnit, kind: "systemd_service", path: dir, match: anyUnit, deep: true, read: unitLine, links: true})
	}
	for _, dir := range []string{"/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators",
		"/etc/systemd/user-generators", "/usr/lib/systemd/user-generators", "/usr/lib/systemd/system-sleep", "/usr/lib/systemd/system-shutdown", "/etc/init.d", "/etc/rc.d/init.d", "/etc/local.d"} {
		places = append(places, startPlace{place: placeBootScript, kind: "startup_item", path: dir, read: shellLine, script: true})
	}
	return append(places,
		startPlace{place: placeBootScript, kind: "startup_item", path: "/etc/rc.local", read: shellLine},
		startPlace{place: placeBootScript, kind: "startup_item", path: "/etc/rc.d/rc.local", read: shellLine},
		startPlace{place: placeBootScript, kind: "startup_item", path: "/etc/inittab", read: inittabLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/profile", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/profile.d", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/bash.bashrc", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/bashrc", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/zsh", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/zshrc", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/zshenv", read: shellLine},
		startPlace{place: placeShell, kind: "startup_item", path: "/etc/environment", read: shellLine},
		startPlace{place: placeSSHScript, kind: "startup_item", path: "/etc/ssh/sshrc", read: shellLine},
		startPlace{place: placePreload, kind: "startup_item", path: preloadFile, read: libraryLine},
		startPlace{place: placeLibraryPath, kind: "startup_item", path: "/etc/ld.so.conf.d", match: confFile, read: libraryFolderLine},
		startPlace{place: placeDevice, kind: "startup_item", path: "/etc/udev/rules.d", match: rulesFile, read: deviceLine},
		startPlace{place: placeDevice, kind: "startup_item", path: "/usr/lib/udev/rules.d", match: rulesFile, read: deviceLine},
		startPlace{place: placeSignIn, kind: "startup_item", path: "/etc/pam.conf", read: signInLine},
		startPlace{place: placeSignIn, kind: "startup_item", path: "/etc/pam.d", read: signInLine},
		startPlace{place: placeDesktop, kind: "startup_item", path: "/etc/xdg/autostart", match: desktopFile, read: desktopLine},
		startPlace{place: placeMessage, kind: "startup_item", path: "/etc/update-motd.d", read: shellLine, script: true},
		startPlace{place: placeNetwork, kind: "startup_item", path: "/etc/NetworkManager/dispatcher.d", read: shellLine, script: true},
		startPlace{place: placeModule, kind: "startup_item", path: "/etc/modules", read: moduleLine},
		startPlace{place: placeModule, kind: "startup_item", path: "/etc/modules-load.d", match: confFile, read: moduleLine},
	)
}

func macTextPlaces() []startPlace {
	places := []startPlace{
		{place: placeCron, kind: "cron_job", path: "/etc/crontab", read: systemCronLine},
		{place: placeCron, kind: "cron_job", path: "/var/at/tabs", read: userCronLine},
		{place: placeAt, kind: "cron_job", path: "/var/at/jobs", read: shellLine},
		{place: placeBootScript, kind: "startup_item", path: "/etc/rc.local", read: shellLine},
		{place: placeBootScript, kind: "startup_item", path: "/etc/rc.common", read: shellLine},
		{place: placeSSHScript, kind: "startup_item", path: "/etc/ssh/sshrc", read: shellLine},
		{place: placeSignIn, kind: "startup_item", path: "/etc/pam.d", read: signInLine},
	}
	for _, often := range []string{"daily", "weekly", "monthly"} {
		places = append(places, startPlace{place: placeCronScript, kind: "cron_job", path: "/etc/periodic/" + often, read: shellLine, script: true})
	}
	for _, file := range []string{"profile", "bashrc", "zshrc", "zshenv", "zprofile", "zlogin"} {
		places = append(places, startPlace{place: placeShell, kind: "startup_item", path: "/etc/" + file, read: shellLine})
	}
	return places
}

// personalPlaces are below the folder of each person.
func personalPlaces() []startPlace {
	var places []startPlace
	for _, file := range []string{".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_aliases", ".bash_logout", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
		".config/fish/config.fish", ".xprofile", ".xsession", ".xinitrc", ".xsessionrc"} {
		places = append(places, startPlace{place: placeShell, kind: "startup_item", path: "/" + file, read: shellLine})
	}
	return append(places,
		startPlace{place: placeKeys, kind: "startup_item", path: "/.ssh/authorized_keys", read: keyLine},
		startPlace{place: placeKeys, kind: "startup_item", path: "/.ssh/authorized_keys2", read: keyLine},
		startPlace{place: placeSSHScript, kind: "startup_item", path: "/.ssh/rc", read: shellLine},
		startPlace{place: placeUnit, kind: "systemd_service", path: "/.config/systemd/user", match: anyUnit, deep: true, read: unitLine, links: true},
		startPlace{place: placeUnit, kind: "systemd_service", path: "/.local/share/systemd/user", match: anyUnit, deep: true, read: unitLine, links: true},
		startPlace{place: placeDesktop, kind: "startup_item", path: "/.config/autostart", match: desktopFile, read: desktopLine},
	)
}

// accountHomes reads the folders of all accounts.
func accountHomes(root string) []string {
	homes := []string{"/root"}
	data, _ := readBounded(filepath.Join(root, "/etc/passwd"), 4<<20)
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(line, ":"); len(f) == 7 && strings.HasPrefix(f[5], "/") && f[5] != "/" {
			homes = append(homes, filepath.ToSlash(filepath.Clean(f[5])))
		}
	}
	for _, parent := range []string{"/home", "/Users"} {
		list, _ := os.ReadDir(filepath.Join(root, parent))
		for _, d := range list {
			if d.IsDir() {
				homes = append(homes, parent+"/"+d.Name())
			}
		}
	}
	slices.Sort(homes)
	homes = slices.Compact(homes)
	return homes[:min(len(homes), maxStartHomes)]
}

func (r *startFiles) at(path string) string { return filepath.Join(r.root, filepath.FromSlash(path)) }

// add reads all places into the list.
func (r *startFiles) add(list *startList, places, personal []startPlace) {
	if r.cache == nil {
		r.cache = map[string]cachedStart{}
	}
	r.used = map[string]bool{}
	seen := map[string]bool{} // /lib and /usr/lib can be one folder
	for _, p := range places {
		r.place(list, p, p.path, false, seen)
	}
	for _, home := range r.homes(r.root) {
		if shut := r.shut(home); shut != "" {
			if !slices.Contains(list.unread, shut) {
				list.unread = append(list.unread, shut)
			}
			continue
		}
		if info, err := os.Stat(r.at(home)); err != nil || !info.IsDir() {
			continue
		}
		scope := "home:" + home
		if f, err := os.Open(r.at(home)); errors.Is(err, fs.ErrPermission) {
			list.unread = append(list.unread, home)
			continue
		} else if err == nil {
			_ = f.Close()
		}
		before := len(list.unread)
		for _, p := range personal {
			p.path = home + p.path
			r.place(list, p, scope, true, seen)
		}
		if len(list.unread) == before {
			list.scopes[scope] = true
		} else {
			delete(list.scopes, scope)
		}
	}
	for path := range r.cache {
		if !r.used[path] {
			delete(r.cache, path)
		}
	}
}

// shut returns the folder that hides a home from the engine. The service
// setting ProtectHome puts an empty folder without any rights in its place.
func (r *startFiles) shut(home string) string {
	closed := r.closed
	if closed == nil {
		closed = func(path string) bool {
			info, err := os.Stat(path)
			return err == nil && info.IsDir() && info.Mode().Perm() == 0 || errors.Is(err, fs.ErrPermission)
		}
	}
	for _, path := range []string{home, slashDir(home)} {
		if path != "/" && closed(r.at(path)) {
			return path
		}
	}
	return ""
}

func (r *startFiles) place(list *startList, p startPlace, scope string, personal bool, seen map[string]bool) {
	full := r.at(p.path)
	info, err := os.Stat(full)
	switch {
	case errors.Is(err, fs.ErrNotExist) || err != nil && errors.Is(err, syscall.ENOTDIR):
		list.scopes[scope] = true
		if parent, err := os.Stat(r.at(slashDir(p.path))); err == nil && parent.IsDir() {
			list.folders[slashDir(p.path)] = true // it may still come
		}
		return
	case err != nil:
		list.unread = append(list.unread, p.path)
		return
	}
	if real, err := filepath.EvalSymlinks(full); err == nil {
		if seen[real] {
			list.scopes[scope] = true
			return
		}
		seen[real] = true
	}
	whole := true
	if !info.IsDir() {
		list.folders[slashDir(p.path)] = true
		whole = r.file(list, p, p.path, scope, personal)
	} else {
		whole = r.folder(list, p, p.path, scope, personal, p.deep)
	}
	if whole {
		list.scopes[scope] = true
	} else {
		list.unread = append(list.unread, p.path)
	}
}

func (r *startFiles) folder(list *startList, p startPlace, dir, scope string, personal, deep bool) (whole bool) {
	entries, err := os.ReadDir(r.at(dir))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	list.folders[dir] = true
	whole = len(entries) <= maxStartFiles
	for _, d := range entries[:min(len(entries), maxStartFiles)] {
		path := dir + "/" + d.Name()
		if leftOver.MatchString(d.Name()) {
			continue
		}
		if d.IsDir() {
			if deep {
				whole = r.folder(list, p, path, scope, personal, false) && whole
			}
			continue
		}
		if p.match != nil && !p.match.MatchString(d.Name()) {
			continue
		}
		whole = r.file(list, p, path, scope, personal) && whole
	}
	return whole
}

// file adds one file. It is false when the file is there but cannot be read.
func (r *startFiles) file(list *startList, p startPlace, path, scope string, personal bool) bool {
	full := r.at(path)
	own, err := os.Lstat(full)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	e := startEntry{kind: p.kind, place: p.place, scope: scope, path: path, file: path, personal: personal}
	link := own.Mode()&fs.ModeSymlink != 0
	if link {
		target, _ := os.Readlink(full)
		if target == "/dev/null" {
			return true // switched off
		}
		if real, err := filepath.EvalSymlinks(full); err == nil {
			if inside, err := filepath.Rel(r.root, real); err == nil && !strings.HasPrefix(inside, "..") {
				e.file = "/" + filepath.ToSlash(inside)
			}
		}
		// Folders such as multi-user.target.wants only switch units on.
		e.linked = p.links && e.file != path && unitFolder.MatchString(e.file)
	}
	info, err := os.Stat(full)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if !info.Mode().IsRegular() {
		return true
	}
	e.owner = r.owner(full, info)
	e.loose = info.Mode().Perm()&0o002 != 0 && os.PathSeparator == '/'
	changed, number := r.change(full, info)
	r.used[full] = true
	c, kept := r.cache[full]
	if !kept || changed == 0 || c.size != info.Size() || c.changed != changed || c.number != number {
		if c.lines, c.accountNamed, err = readStartLines(full, info.Size(), p); err != nil {
			return errors.Is(err, fs.ErrNotExist)
		}
		c.size, c.changed, c.number = info.Size(), changed, number
		r.cache[full] = c
	}
	e.lines = c.lines
	e.account = c.accountNamed
	if p.script {
		e.program = e.file
		if info.Mode().Perm()&0o111 == 0 && os.PathSeparator == '/' {
			return true // it is never started
		}
	}
	switch {
	case e.account != "":
	case p.place == placeCron && strings.Contains(path, "/spool/") || strings.Contains(path, "/var/at/tabs/"):
		e.account = baseName(path)
	case personal:
		e.account = e.owner
	case p.place == placeAt:
		e.account = e.owner
	case p.place != placeShell && p.place != placeDesktop && p.place != placeCron && p.place != placeKeys && !strings.Contains(path, "/systemd/user"):
		e.account = "root"
	}
	if personal && p.place == placeShell {
		e.ordinary = r.fromTemplate(path, info.Size(), e.lines)
	}
	if len(e.lines) > 0 {
		list.entries = append(list.entries, e)
	}
	return true
}

// fromTemplate is true for a file that every new account gets.
func (r *startFiles) fromTemplate(path string, size int64, lines []startLine) bool {
	for _, folder := range []string{"/etc/skel/", "/System/Library/User Template/Non_localized/", "/usr/share/skel/"} {
		info, err := os.Stat(r.at(folder + baseName(path)))
		if err != nil || info.Size() != size {
			continue
		}
		if template, _, err := readStartLines(r.at(folder+baseName(path)), size, startPlace{read: shellLine}); err == nil && slices.Equal(template, lines) {
			return true
		}
	}
	return false
}

// readStartLines returns the lines that count. Anything that is not text
// becomes one line with its hash.
func readStartLines(path string, size int64, p startPlace) (lines []startLine, account string, err error) {
	if size > maxStartFile {
		hash, err := hashFile(path)
		return []startLine{{text: "sha256 " + hash}}, "", err
	}
	data, err := readBounded(path, maxStartFile)
	if err != nil {
		return nil, "", err
	}
	if slices.Contains(data, 0) {
		sum := sha256.Sum256(data)
		return []startLine{{text: "sha256 " + base64.RawStdEncoding.EncodeToString(sum[:])}}, "", nil
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.ToValidUTF8(line, "?"))
		if line == "" || line[0] == '#' && !strings.HasPrefix(line, "#!") || line[0] == ';' {
			continue
		}
		if len(line) > maxStartLineLength {
			sum := sha256.Sum256([]byte(line))
			line = line[:maxStartLineLength] + " " + base64.RawStdEncoding.EncodeToString(sum[:])
		}
		l := p.read(line)
		if who, ok := strings.CutPrefix(line, "User="); ok && p.place == placeUnit {
			account = strings.TrimSpace(who)
		}
		lines = append(lines, l)
	}
	return lines, account, nil
}

var (
	cronEntry      = regexp.MustCompile(`^-?(@\w+|(\S+\s+){4}\S+)\s+(.*)$`)
	cronVariable   = regexp.MustCompile(`^[A-Za-z_]\w*\s*=`)
	anacronEntry   = regexp.MustCompile(`^(@\w+|\d+)\s+\d+\s+\S+\s+(.*)$`)
	unitStart      = regexp.MustCompile(`^Exec\w+\s*=\s*(.*)$`)
	deviceCommand  = regexp.MustCompile(`\b(RUN(?:\{\w+\})?\s*\+?:?=|PROGRAM\s*=?=|IMPORT\{program\}\s*=?=)\s*"((?:[^"\\]|\\.)*)"`)
	signInModule   = regexp.MustCompile(`\s(\S+\.so)\b(.*)$`)
	keyCommand     = regexp.MustCompile(`(?:^|,)command="((?:[^"\\]|\\.)*)"`)
	publicKey      = regexp.MustCompile(`(?:^|\s)((?:ssh|ecdsa|sk)-\S+)\s+([A-Za-z0-9+/=]{20,})(?:\s+(.*))?$`)
	shellAssigns   = regexp.MustCompile(`^(export|declare|local|readonly|typeset)\s`)
	exportedAfter  = regexp.MustCompile(`^\w+=[^;]*;\s*export\s+\w+$|^umask\s+\d+$`)
	shellStructure = regexp.MustCompile(`^(if|then|else|elif|fi|for|do|done|while|until|case|esac|function|\{|\}|\)|;;|return|exit|set|shopt|unset|alias|test|\[|\]|[\w.-]+\(\)|[\w*|.-]+\))(\s|;|$)|^\[\[?\s`)
)

func systemCronLine(line string) startLine {
	l := userCronLine(line)
	if _, command, ok := strings.Cut(l.command, " "); ok { // the account comes first
		l.command = strings.TrimSpace(command)
	}
	return l
}

func userCronLine(line string) startLine {
	l := startLine{text: line}
	if m := cronEntry.FindStringSubmatch(line); m != nil && !cronVariable.MatchString(line) {
		l.command = strings.TrimSpace(m[3])
	}
	return l
}

func anacronLine(line string) startLine {
	l := startLine{text: line}
	if m := anacronEntry.FindStringSubmatch(line); m != nil {
		l.command = m[2]
	}
	return l
}

func unitLine(line string) startLine {
	l := startLine{text: line}
	if m := unitStart.FindStringSubmatch(line); m != nil {
		l.command = strings.TrimLeft(m[1], "-@:+!|")
	} else if gradeLoadPath(line) > core.SeverityInfo {
		l.command = line
	}
	return l
}

func inittabLine(line string) startLine {
	l := startLine{text: line}
	if f := strings.SplitN(line, ":", 4); len(f) == 4 {
		l.command = f[3]
	}
	return l
}

func libraryLine(line string) startLine { return startLine{text: line, command: line} }

func libraryFolderLine(line string) startLine {
	l := startLine{text: line}
	if openUnixFolder.MatchString(strings.TrimSuffix(line, "/") + "/") {
		l.command = strings.TrimSuffix(line, "/") + "/"
	}
	return l
}

func moduleLine(line string) startLine { return startLine{text: line} }

func deviceLine(line string) startLine {
	l := startLine{text: line}
	if m := deviceCommand.FindStringSubmatch(line); m != nil {
		l.command = m[2]
	}
	return l
}

func signInLine(line string) startLine {
	l := startLine{text: line}
	m := signInModule.FindStringSubmatch(line)
	if m == nil {
		return l
	}
	options := strings.Fields(m[2])
	if baseName(m[1]) == "pam_exec.so" {
		for i, o := range options {
			if strings.HasPrefix(o, "/") {
				l.command = strings.Join(options[i:], " ")
				break
			}
		}
	} else if strings.HasPrefix(m[1], "/") {
		l.command = m[1]
	}
	return l
}

func desktopLine(line string) startLine {
	l := startLine{text: line}
	if command, ok := strings.CutPrefix(line, "Exec="); ok {
		l.command = command
	}
	return l
}

// shellLine leaves the command empty for lines that only steer the script.
func shellLine(line string) startLine {
	l := startLine{text: line}
	if strings.HasPrefix(line, "#!") || shellStructure.MatchString(line) && !strings.ContainsAny(line, "|$`&") {
		return l
	}
	if shellAssigns.MatchString(line) || cronVariable.MatchString(line) && !strings.ContainsAny(line, " `(") {
		// A variable can put a library into every program.
		if gradeLoadPath(line) == core.SeverityInfo {
			return l
		}
	}
	if exportedAfter.MatchString(line) { // jobs of at begin with all variables
		return l
	}
	l.command = line
	return l
}

// keyLine shows a key by its fingerprint, as ssh-keygen prints it.
func keyLine(line string) startLine {
	m := publicKey.FindStringSubmatch(line)
	if m == nil {
		return startLine{text: line}
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m[2], "="))
	if err != nil {
		raw = []byte(m[2]) // still no reason to show it
	}
	sum := sha256.Sum256(raw)
	l := startLine{text: strings.TrimSpace(cmp.Or(m[3], "no name") + " " + m[1] + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]))}
	if c := keyCommand.FindStringSubmatch(line); c != nil {
		l.command = strings.ReplaceAll(c[1], `\"`, `"`)
		l.text += " command=" + l.command
	}
	return l
}

// resolveIn finds a program that is named without its folder.
func (r *startFiles) resolveIn(program string) string {
	if strings.ContainsAny(program, `/\`) || program == "" {
		return program
	}
	for _, dir := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if info, err := os.Stat(r.at(dir + "/" + program)); err == nil && info.Mode().IsRegular() {
			return dir + "/" + program
		}
	}
	return program
}
