package runtime

// What the file integrity watch knows about each file, how it describes a
// change, and the lists of folders that are worth watching on each system.

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxDiffFile      = 64 << 10
	maxDiffMemory    = 8 << 20 // text of all files together
	maxDiffLines     = 8       // shown in an alert, each way
	maxDiffLine      = 160
	maxFileAlerts    = 10             // in one pass; the rest share one
	fullReadAfter    = 24 * time.Hour // even when nothing seems to have changed
	clockStep        = 2 * time.Second
	fileWatchSettles = 2 * time.Second
	fileWatchPause   = 10 * time.Second // between two passes that writes asked for
)

// fileRecord is what is remembered about one file.
type fileRecord struct {
	Hash    string   `json:"h"`
	Link    string   `json:"l,omitempty"`
	Size    int64    `json:"s"`
	Mode    uint32   `json:"m"`
	Owner   string   `json:"o,omitempty"`
	Group   string   `json:"g,omitempty"`
	Written int64    `json:"w"` // time that a program can set
	Changed int64    `json:"c"` // time that only the system sets
	Number  uint64   `json:"n"`
	Checked int64    `json:"r"`           // when the contents were read
	Marks   []string `json:"t,omitempty"` // one for each line of a small text file

	lines []string // the same lines, with secrets hidden; never saved
}

type savedFiles struct {
	Since time.Time             `json:"since"`
	Roots map[string]bool       `json:"roots"`
	Files map[string]fileRecord `json:"files"`
}

// filePresets are folders that seldom change outside of updates.
func filePresets(name, goos string) []string {
	windows := cmp.Or(os.Getenv("SystemRoot"), `C:\Windows`)
	data := cmp.Or(os.Getenv("ProgramData"), `C:\ProgramData`)
	in32 := func(names ...string) (all []string) {
		for _, n := range names {
			all = append(all, windows+`\System32\`+n)
		}
		return all
	}
	return map[string][]string{
		"linux system":        {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/boot"},
		"linux configuration": {"/etc"},
		"linux web":           {"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"},
		"windows system": append(in32("cmd.exe", "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe",
			"lsass.exe", "services.exe", "svchost.exe", "winlogon.exe", "userinit.exe", "logonui.exe", "reg.exe", "net.exe", "net1.exe", "sc.exe", "schtasks.exe", "taskmgr.exe", `WindowsPowerShell\v1.0\powershell.exe`),
			windows+`\explorer.exe`),
		"windows configuration": append(in32(`drivers\etc`, `GroupPolicy`, `inetsrv\config`), data+`\ssh`),
		"windows web":           {`C:\inetpub\wwwroot`},
		"darwin system":         {"/usr/local/bin", "/usr/local/sbin", "/Library/PrivilegedHelperTools"},
		"darwin configuration":  {"/private/etc", "/Library/Security", "/Library/Managed Preferences"},
		"darwin web":            {"/Library/WebServer/Documents", "/opt/homebrew/var/www", "/usr/local/var/www"},
	}[goos+" "+name]
}

// These change all the time and nobody gains anything from them.
var restlessFiles = []string{"/etc/mtab", "/etc/adjtime", "/etc/cups/subscriptions.conf*", "/etc/lvm/archive/*", "/etc/lvm/backup/*", "/private/etc/cups/subscriptions.conf*"}

type fileWatchSettings struct {
	presets, roots, ignore []string
}

func parseFileWatchSettings(settings map[string]any) (fileWatchSettings, error) {
	var out fileWatchSettings
	var err error
	if out.presets, err = core.TextListSetting(settings, "file_integrity_presets"); err != nil {
		return out, err
	}
	for _, name := range out.presets {
		if !slices.Contains([]string{"system", "configuration", "web"}, name) {
			return out, fmt.Errorf("file_integrity_presets: %q is not one of system, configuration, web", name)
		}
		out.roots = append(out.roots, filePresets(name, goruntime.GOOS)...)
	}
	if out.ignore, err = core.TextListSetting(settings, "file_integrity_ignore"); err != nil {
		return out, err
	}
	for _, pattern := range out.ignore {
		if _, err := filepath.Match(pattern, "x"); err != nil || strings.Trim(pattern, `*?/\. `) == "" {
			return out, fmt.Errorf("file_integrity_ignore: %q is not a path or a pattern such as *.log", pattern)
		}
	}
	return out, nil
}

// ValidateFileWatchSettings checks the settings without reading any file.
func ValidateFileWatchSettings(settings map[string]any) error {
	_, err := parseFileWatchSettings(settings)
	return err
}

// existingRoots leaves out what is not there, and folders that are only another
// name for one in the list.
func existingRoots(paths []string) []string {
	var out []string
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err == nil && !slices.ContainsFunc(out, func(o string) bool { return within(real, o) }) {
			out = append(out, real)
		}
	}
	return out
}

func (fim *FileIntegrityMonitor) ignored(path string) bool {
	path = filepath.ToSlash(path)
	for _, pattern := range slices.Concat(restlessFiles, fim.ignore) {
		pattern = filepath.ToSlash(pattern)
		if full, _ := filepath.Match(pattern, path); full || strings.HasPrefix(path, strings.TrimSuffix(pattern, "/")+"/") {
			return true
		}
		if name, _ := filepath.Match(pattern, slashBase(path)); name && !strings.Contains(pattern, "/") {
			return true
		}
	}
	return false
}

func slashBase(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }

// record reads one file. A file whose times, size and number are as before is
// not read again until a day has passed.
func (fim *FileIntegrityMonitor) record(path string, info fs.FileInfo, old fileRecord, known bool, readHash func(string) (string, error)) (r fileRecord, ok bool, err error) {
	if info.Mode()&fs.ModeSymlink != 0 {
		if r.Link, err = os.Readlink(path); err != nil {
			return r, false, err
		}
		target, statErr := os.Stat(path)
		real, realErr := filepath.EvalSymlinks(path)
		if statErr != nil || realErr != nil || !target.Mode().IsRegular() || slices.ContainsFunc(fim.paths, func(root string) bool { return within(real, root) }) {
			return r, true, nil // a broken link, a folder, or a file with a record of its own
		}
		info = target
	}
	if !info.Mode().IsRegular() {
		return r, false, nil // reading a pipe or a device could wait for ever
	}
	r.Size, r.Mode, r.Written = info.Size(), uint32(info.Mode()), info.ModTime().UnixNano()
	r.Owner, r.Group = fileOwner(path, info), fileGroup(info)
	r.Changed, r.Number = lastChange(path, info)
	now := time.Now()
	if known && r.Changed != 0 && old.Changed == r.Changed && old.Number == r.Number && old.Size == r.Size && old.Written == r.Written &&
		old.Checked-old.Changed > int64(clockStep) && now.Sub(time.Unix(0, old.Checked)) < fullReadAfter {
		r.Hash, r.Checked, r.Marks, r.lines = old.Hash, old.Checked, old.Marks, old.lines
		return r, true, nil
	}
	if r.Hash, err = readHash(path); err != nil {
		return r, false, err
	}
	r.Checked = now.UnixNano()
	if known && old.Hash == r.Hash {
		r.Marks, r.lines = old.Marks, old.lines
	}
	if r.lines == nil && r.Size <= maxDiffFile && (!neverShown.MatchString(filepath.ToSlash(path)) || plainAccountList.MatchString(path)) {
		r.Marks, r.lines = fim.text(path)
	}
	return r, true, nil
}

// neverShown are files whose contents may be a secret as a whole.
var neverShown = regexp.MustCompile(`(?i)(^|/)(g?shadow-?|\.env[^/]*|[^/]*\.env|[^/]*(secret|credential|passw(or)?d|token|private)[^/]*|\.netrc|\.pgpass|\.my\.cnf|\.htpasswd|\.git-credentials|\.npmrc|\.pypirc|id_[^/]*|ssh_host_[^/]*_key|[^/]*\.(key|pem|p12|pfx|jks|kdbx?|keytab|ppk|gpg|ovpn|asc)|wpa_supplicant[^/]*|sam|security|system)$|/(ssl/private|system-connections|wireguard|config\.json\.d|\.kube|\.aws|\.docker|\.gnupg|openvpn|letsencrypt)/`)

var plainAccountList = regexp.MustCompile(`^(/private)?/etc/passwd-?$`) // holds no passwords on today's systems

func (fim *FileIntegrityMonitor) text(path string) (marks, lines []string) {
	if fim.textBytes > maxDiffMemory {
		return nil, nil
	}
	data, err := readBounded(path, maxDiffFile)
	if err != nil || !utf8.Valid(data) || slices.Contains(data, 0) {
		return nil, nil
	}
	lines = []string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if fim.store != nil {
			marks = append(marks, fim.store.mark(line))
		} else {
			marks = append(marks, line)
		}
		shown := shownFileLine(line)
		lines = append(lines, shown)
		fim.textBytes += len(shown) + 16
	}
	return marks, lines
}

var (
	// A line such as "secret: |" or "-----BEGIN" says that a secret follows.
	secretBlock = regexp.MustCompile(`(?i)-----BEGIN|^[A-Za-z0-9+/=]{40,}$`)
	opaqueText  = regexp.MustCompile(`[A-Za-z0-9+/_=.~$-]{20,}`)
	// A name that means a secret, and the value behind it, also without = or :.
	secretPair = regexp.MustCompile(`(?i)([^=:\s"',;{]*(pass|pwd|secret|token|key|credential|auth|community|salt|private|dsn|cookie)[^=:\s"']*["']?)(\s*[=:]\s*|\s+)("[^"]*"?|'[^']*'?|[^\s,;]+)`)
	surelyOne  = regexp.MustCompile(`(?i)passw|passphrase|pwd|secret|token|credential|community`)
	plainValue = regexp.MustCompile(`(?i)^["']?(yes|no|true|false|on|off|none|null|\d{1,5}|/[\w./-]*)["']?$`)
	plainWord  = regexp.MustCompile(`^["']?[A-Za-z]+(-[a-z]+)?["']?$`)
)

// shownFileLine is a line as an alert may show it. Too much hidden is better
// than one secret shown.
func shownFileLine(line string) string {
	line = cleanProcessText(line, 4*maxDiffLine)
	if secretBlock.MatchString(line) {
		return core.RedactedValue
	}
	line = secretPair.ReplaceAllStringFunc(line, func(pair string) string {
		m := secretPair.FindStringSubmatch(pair)
		if plainValue.MatchString(m[4]) || plainWord.MatchString(m[4]) && !strings.ContainsAny(m[3], "=:") && !surelyOne.MatchString(m[1]) {
			return pair
		}
		return m[1] + m[3] + core.RedactedValue
	})
	line = opaqueText.ReplaceAllStringFunc(core.RedactCommandLine(line), func(s string) string {
		letters, digits := 0, 0
		for _, r := range s {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
				letters++
			}
		}
		if digits < 3 || letters < 3 || strings.HasPrefix(s, "/") {
			return s
		}
		return core.RedactedValue
	})
	return truncate(line, maxDiffLine)
}

// describe compares two records of one file. It is empty when nothing that
// counts has changed.
func describe(change *FileChange, old, now fileRecord) {
	say := func(format string, args ...any) { change.What = append(change.What, fmt.Sprintf(format, args...)) }
	if old.Link != now.Link {
		say("it points to %q instead of %q", now.Link, old.Link)
	}
	contents := old.Hash != now.Hash
	if contents && old.Link == now.Link {
		say("contents")
		if old.Size != now.Size {
			say("size %d to %d bytes", old.Size, now.Size)
		}
		if old.Written != 0 && now.Written < old.Written {
			say("its time was set back to %s", time.Unix(0, now.Written).UTC().Format("2006-01-02 15:04 UTC"))
		} else if now.Written == old.Written {
			say("its time was kept as it was")
		}
	}
	// Records of an older version hold no rights.
	if old.Mode != 0 && now.Mode != 0 && old.Mode != now.Mode {
		say("rights %s to %s", fs.FileMode(old.Mode), fs.FileMode(now.Mode))
		gained := fs.FileMode(now.Mode) &^ fs.FileMode(old.Mode)
		change.Powerful = gained&(fs.ModeSetuid|fs.ModeSetgid) != 0
		change.Loose = gained&0o002 != 0 && os.PathSeparator == '/'
	}
	if old.Owner != now.Owner && old.Owner != "" && now.Owner != "" {
		say("owner %s to %s", old.Owner, now.Owner)
		change.NewOwner = true
	}
	if old.Group != now.Group && old.Group != "" && now.Group != "" {
		say("group %s to %s", old.Group, now.Group)
	}
	if contents {
		change.Added, change.Removed, change.Lost = lineChanges(old, now)
	}
}

// lineChanges returns the lines that were added and removed. lost counts
// removed lines whose text is not known, because it is from before the start.
func lineChanges(old, now fileRecord) (added, removed []string, lost int) {
	if old.Marks == nil || now.Marks == nil {
		return nil, nil, 0
	}
	count := map[string]int{}
	for _, m := range old.Marks {
		count[m]++
	}
	for i, m := range now.Marks {
		if count[m]--; count[m] < 0 && i < len(now.lines) {
			added = append(added, now.lines[i])
		}
	}
	count = map[string]int{}
	for _, m := range now.Marks {
		count[m]++
	}
	for i, m := range old.Marks {
		if count[m]--; count[m] < 0 {
			if i < len(old.lines) {
				removed = append(removed, old.lines[i])
			} else {
				lost++
			}
		}
	}
	return added, removed, lost
}

// details is the part of an alert that says what changed.
func (c FileChange) details() string {
	var b strings.Builder
	if len(c.What) > 0 {
		b.WriteString(" Changed: " + strings.Join(c.What, ", ") + ".")
	}
	show := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintf(&b, " %s: %q", title, lines[:min(len(lines), maxDiffLines)])
		if len(lines) > maxDiffLines {
			fmt.Fprintf(&b, " and %d more lines", len(lines)-maxDiffLines)
		}
		b.WriteString(".")
	}
	show("Added", c.Added)
	show("Removed", c.Removed)
	if c.Lost > 0 {
		fmt.Fprintf(&b, " Older lines that are gone: %d.", c.Lost)
	}
	switch {
	case c.Writer != nil:
		fmt.Fprintf(&b, " Written by %s (account %s, parent %s).", startText(c.Writer.name, 100), cmp.Or(c.Writer.account, "unknown"), cmp.Or(startText(c.Writer.parent, 100), "unknown"))
	case len(c.What) > 0:
		b.WriteString(" Who changed it is not known.")
	}
	if c.Origin.text != "" && c.Origin.text != "not signed" {
		b.WriteString(" File: " + c.Origin.text + ".")
	}
	if c.Stopped {
		b.WriteString(" This happened while 1-SEC was not running.")
	}
	return b.String()
}

// load brings back what the last run of the engine knew.
func (fim *FileIntegrityMonitor) load() (found string, err error) {
	if fim.store == nil {
		return savedFirst, nil
	}
	var saved savedFiles
	found, err = fim.store.load(&saved)
	fim.mu.Lock()
	defer fim.mu.Unlock()
	if saved.Files == nil {
		return found, err
	}
	fim.since, fim.stopped = saved.Since, true
	for root := range saved.Roots {
		if slices.Contains(fim.paths, root) {
			fim.learned[root] = true
		}
	}
	for path, r := range saved.Files {
		if found == savedChanged {
			r.Marks = nil // perhaps made with another key
		}
		if root := fim.rootOf(path); root != "" && fim.learned[root] {
			fim.baseline[path] = r
		}
	}
	return found, err
}

func (fim *FileIntegrityMonitor) rootOf(path string) string {
	for _, root := range fim.paths {
		if within(path, root) {
			return root
		}
	}
	return ""
}

func (fim *FileIntegrityMonitor) save() (touched bool, err error) {
	if fim.store == nil {
		return false, nil
	}
	fim.mu.Lock()
	defer fim.mu.Unlock()
	if !fim.dirty {
		return false, nil
	}
	if fim.since.IsZero() {
		fim.since = time.Now().UTC()
	}
	touched, err = fim.store.save(savedFiles{Since: fim.since, Roots: fim.learned, Files: fim.baseline})
	fim.dirty = err != nil
	return touched, err
}

// near is true for a file in a folder that the watch reads.
func (fim *FileIntegrityMonitor) near(path string) bool {
	fim.seenMu.Lock()
	defer fim.seenMu.Unlock()
	return fim.seenFolders[filepath.Dir(path)]
}

func (fim *FileIntegrityMonitor) folders() []string {
	fim.seenMu.Lock()
	defer fim.seenMu.Unlock()
	out := make([]string, 0, len(fim.seenFolders))
	for f := range fim.seenFolders {
		out = append(out, f)
	}
	return out
}

// soon asks for a pass before the next one is due.
func (fim *FileIntegrityMonitor) soon() {
	select {
	case fim.wake <- struct{}{}:
	default:
	}
}

func (w *Watcher) fimLoop() {
	if found, err := w.fim.load(); err != nil {
		w.logger.Warn().Err(err).Msg("the record of watched files cannot be kept")
		w.fim.store.file = ""
	} else if found == savedChanged || found == savedGone {
		w.reportTouched("watched files", w.fim.store.file, found)
	}
	w.pollFileIntegrity()
	if w.ctx.Err() == nil {
		w.logger.Info().Int("files", w.FileIntegrityStatus().Files).Msg("learned the watched files; changes are reported from now on")
	}
	ticker := time.NewTicker(w.fim.interval)
	defer ticker.Stop()
	for {
		wait := fileWatchSettles
		select {
		case <-w.ctx.Done():
			return
		case <-ticker.C:
			wait = 0
		case <-w.fim.wake:
		}
		select {
		case <-w.ctx.Done():
			return
		case <-time.After(wait):
		}
		w.pollFileIntegrity()
		if wait > 0 {
			select {
			case <-w.ctx.Done():
				return
			case <-time.After(fileWatchPause):
			}
		}
	}
}

// pollFileIntegrity makes one pass and reports what changed.
func (w *Watcher) pollFileIntegrity() int {
	ctx := w.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	result := w.fim.scan(ctx, false, hashFile)
	w.setPollingCoverage(result)
	if result.stopped {
		return 0
	}
	if touched, err := w.fim.save(); err != nil {
		w.logger.Warn().Err(err).Msg("the record of watched files was not saved")
	} else if touched {
		w.reportTouched("watched files", w.fim.store.file, savedChanged)
	}
	w.reportFileChanges(result.changes)
	return len(result.changes)
}

// reportFileChanges raises one alert for what packages brought, one for each
// other file, and one for the rest when there are very many.
func (w *Watcher) reportFileChanges(changes []FileChange) {
	changes = slices.DeleteFunc(changes, w.own.routine)
	if len(changes) == 0 {
		return
	}
	var paths []string
	for _, c := range changes {
		if c.Type != "deleted" {
			paths = append(paths, c.Path)
		}
	}
	origins := fileOrigins(paths)
	var packaged, others []FileChange
	for _, c := range changes {
		c.Origin = origins[c.Path]
		if c.Type != "deleted" && w.writers != nil {
			c.Writer = w.writers.of(c.Path)
		}
		c.Severity = w.gradeFileChange(c)
		// Away from Linux, a signature only says who made a file. A known
		// program in the place of another one is signed too.
		if c.Origin.intact && goruntime.GOOS == "linux" && !c.Powerful && !c.Loose {
			c.Severity = core.SeverityLow
			packaged = append(packaged, c)
			continue
		}
		others = append(others, c)
	}
	slices.SortStableFunc(others, func(a, b FileChange) int { return int(b.Severity) - int(a.Severity) })
	if len(packaged) == 1 {
		others, packaged = append(others, packaged[0]), nil
	}
	shown := others
	if len(others) > maxFileAlerts {
		// High ones come first and are shown alone as far as there is room.
		n := 0
		for n < maxFileAlerts && others[n].Severity >= core.SeverityHigh {
			n++
		}
		shown = others[:n]
		w.reportFileGroup(others[n:], "Many Watched Files Changed", "%d files changed at the same time: %s.", others[n].Severity)
	}
	for _, c := range shown {
		w.emitFileChange(c, "polling")
	}
	if len(packaged) > 0 {
		w.reportFileGroup(packaged, "Package Changed Watched Files", "%d files were installed or updated, and each is exactly as its package brought it: %s.", core.SeverityLow)
	}
}

func (w *Watcher) gradeFileChange(c FileChange) core.Severity {
	switch {
	case c.Powerful:
		return core.SeverityHigh // it now runs with the rights of its owner
	case signInHelpers.MatchString(c.Path) && c.Twin != "":
		return core.SeverityHigh
	case isSensitivePath(c.Path) && c.Type != "attrib":
		return core.SeverityHigh
	case c.Type == "attrib" && !c.Loose && !c.NewOwner:
		return core.SeverityLow
	}
	return core.SeverityMedium
}

func (w *Watcher) reportFileGroup(group []FileChange, title, format string, severity core.Severity) {
	var names []string
	for _, c := range group {
		w.fileChangeEvent(c, "polling", c.Severity)
		if len(names) < 8 {
			name := fmt.Sprintf("%s (%s)", c.Path, c.Type)
			if c.Origin.intact {
				name = fmt.Sprintf("%s (%s, %s)", c.Path, c.Type, c.Origin.text)
			}
			names = append(names, name)
		}
	}
	if len(group) > len(names) {
		names = append(names, fmt.Sprintf("and %d more", len(group)-len(names)))
	}
	text := fmt.Sprintf(format, len(group), strings.Join(names, ", "))
	if group[0].Stopped {
		text += " This happened while 1-SEC was not running."
	}
	event := core.NewSecurityEvent(ModuleName, "file_integrity_violation", severity, text)
	event.ObservationOnly = true
	event.Details["path"], event.Details["files"] = group[0].Path, len(group)
	alert := core.NewAlert(event, title, text)
	runtimeResponseEvidence(alert, event)
	alert.Mitigations = getRuntimeMitigations("file_integrity_violation")
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
}

// fileChangeEvent sends the change to the other parts of the engine.
func (w *Watcher) fileChangeEvent(change FileChange, source string, severity core.Severity) *core.SecurityEvent {
	event := core.NewSecurityEvent(ModuleName, "file_integrity_violation", severity,
		fmt.Sprintf("File integrity change: %s (%s)", change.Path, change.Type))
	event.Details["path"] = change.Path
	event.Details["change_type"] = change.Type
	event.Details["old_hash"] = change.OldHash
	event.Details["new_hash"] = change.NewHash
	event.Details["monitor_source"] = source
	if change.Writer != nil {
		event.Details["process_name"] = change.Writer.name
		event.Details["writer_account"] = change.Writer.account
	}
	w.pipeline.ObserveLocalFile(event, source)
	if w.bus != nil {
		_ = w.bus.PublishEvent(event)
	}
	return event
}

// twin returns another watched file with the same contents.
func (fim *FileIntegrityMonitor) twin(path, hash string) string {
	if hash == "" || !signInHelpers.MatchString(path) {
		return ""
	}
	for other, r := range fim.baseline {
		if other != path && r.Hash == hash {
			return other
		}
	}
	return ""
}
