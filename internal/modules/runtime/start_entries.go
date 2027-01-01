package runtime

// Watches the places where a program can make itself start again: at boot, at
// sign-in, at a set time or with another program. It compares what is there
// with the last look, also across a restart of the engine, and changes nothing.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	startWatchSource   = "runtime_start_watch"
	defaultStartPoll   = 30 * time.Second
	maxStartEntries    = 50000
	maxStartAlerts     = 10               // in one look; the rest share one alert
	maxStartHold       = 10 * time.Minute // while packages are being installed
	startSettles       = time.Second      // after a write, before the next look
	startMemory        = 10 * time.Minute // two sources that see one entry
	maxStartLines      = 4000             // kept for one file
	maxStartLineLength = 4096
)

// startEntry is one thing that starts a program by itself.
type startEntry struct {
	kind     string // the event type that other sources use for it, such as cron_job
	place    string // for people: "cron table"
	scope    string // what was read together; when that fails, its entries stay as they were
	path     string // file or registry key
	name     string // below path, when one file or key holds several
	file     string // the file that decides, after following links
	owner    string // account that owns it
	account  string // account that the program runs as
	program  string // when the command alone does not show it
	lines    []startLine
	linked   bool // only switches on what another entry describes
	loose    bool // other accounts may change it
	personal bool // one person's own settings
	partial  bool // too large to be read in full
	ordinary bool // the same for every new account
}

// startLine is one line that counts. Comments and blank lines do not.
type startLine struct{ text, command string }

func (e startEntry) id() string { return e.path + "\x00" + e.name }

func (e startEntry) hash() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00", e.owner, e.account, e.program, e.loose)
	for _, l := range e.lines {
		fmt.Fprintf(h, "%s\n", l.text)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// startList is one look at all places.
type startList struct {
	entries []startEntry
	scopes  map[string]bool // read completely
	unread  []string        // places that exist but could not be read
	folders map[string]bool // that hold them
}

func newStartList() startList {
	return startList{scopes: map[string]bool{}, folders: map[string]bool{}}
}

type savedStart struct {
	Scope string   `json:"s"`
	Hash  string   `json:"h"`
	Owner string   `json:"o,omitempty"`
	Lines []string `json:"l,omitempty"`
}

type savedStarts struct {
	Since   time.Time             `json:"since"`
	Scopes  map[string]bool       `json:"scopes"`
	Entries map[string]savedStart `json:"entries"`
}

type startChange struct {
	startEntry
	isNew    bool
	added    []startLine
	first    bool   // the first look at this scope
	oldOwner string // when it is another one now
	writer   *fileWriter
}

// fileWriter is the program that last wrote a file.
type fileWriter struct {
	name, command, parent, account string
	server                         bool // a web or database server, or something it started
	packages                       bool // a tool that sets up what packages bring
}

// fileOrigin says where a file comes from.
type fileOrigin struct {
	text   string // "package cron", "signed by Example Ltd"
	intact bool   // and it is unchanged since
}

// StartWatchStatus describes what the watch sees, not whether the computer is clean.
type StartWatchStatus struct {
	State     string     `json:"state"` // starting, observed, degraded or stopped
	Reason    string     `json:"reason,omitempty"`
	Entries   int        `json:"entries"`
	Since     *time.Time `json:"learned_at,omitempty"`
	Saved     bool       `json:"kept_over_restart"`
	Unread    []string   `json:"not_readable,omitempty"`
	Reported  uint64     `json:"reported"`
	Packages  uint64     `json:"changes_by_packages"`
	Removed   uint64     `json:"removed"`
	LastCheck *time.Time `json:"last_check,omitempty"`
}

type startWatch struct {
	list    func() (startList, error)
	origins func(paths []string) map[string]fileOrigin
	busy    func() bool // packages are being installed right now
	writer  func(path string) *fileWriter
	resolve func(program string) string // full path of a program named without one
	report  func(severity core.Severity, title, alertType string, text string, c startChange, origin fileOrigin)
	touched func(found string)
	log     func(format string, args ...any)
	now     func() time.Time
	store   *savedState
	wake    chan struct{}
	done    chan struct{}

	known   savedStarts
	loaded  bool
	fresh   bool                 // nothing was learned yet
	stopped bool                 // the next look compares with the time before this start
	held    map[string]time.Time // changes that wait for the package manager
	told    map[string]toldStart // reported lately

	looking sync.Mutex

	mu      sync.Mutex
	status  StartWatchStatus
	folders map[string]bool
	paths   map[string]bool
}

type startSettings struct {
	enabled bool
	poll    time.Duration
}

func parseStartSettings(settings map[string]any) (startSettings, error) {
	out := startSettings{enabled: true, poll: defaultStartPoll}
	if raw, set := settings["autostart_watch"]; set {
		enabled, ok := raw.(bool)
		if !ok {
			return out, errors.New("autostart_watch must be true or false")
		}
		out.enabled = enabled
	}
	if raw, set := settings["autostart_poll_seconds"]; set {
		n, ok := raw.(int)
		if f, isFloat := raw.(float64); isFloat && f == float64(int(f)) {
			n, ok = int(f), true
		}
		if !ok || n < 2 || n > 3600 {
			return out, errors.New("autostart_poll_seconds must be a whole number from 2 to 3600")
		}
		out.poll = time.Duration(n) * time.Second
	}
	return out, nil
}

// ValidateStartSettings checks the settings without reading any place.
func ValidateStartSettings(settings map[string]any) error {
	_, err := parseStartSettings(settings)
	return err
}

func (s *startWatch) snapshot() StartWatchStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.status
	status.Unread = slices.Clone(status.Unread)
	return status
}

func (s *startWatch) run(ctx context.Context, every time.Duration) {
	defer close(s.done)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.check()
		select {
		case <-ctx.Done():
			s.mu.Lock()
			s.status.State = "stopped"
			s.mu.Unlock()
			return
		case <-ticker.C:
		case <-s.wake:
			select { // a program rarely writes only once
			case <-ctx.Done():
			case <-time.After(startSettles):
			}
		}
	}
}

// soon asks for a look before the next one is due.
func (s *startWatch) soon() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *startWatch) marks(lines []startLine) []string {
	out := make([]string, 0, min(len(lines), maxStartLines))
	for _, l := range lines[:min(len(lines), maxStartLines)] {
		out = append(out, s.store.mark(l.text))
	}
	return out
}

func (s *startWatch) learn(e startEntry) {
	s.known.Entries[e.id()] = savedStart{Scope: e.scope, Hash: e.hash(), Owner: e.owner, Lines: s.marks(e.lines)}
}

// check looks at every place once.
func (s *startWatch) check() {
	s.looking.Lock()
	defer s.looking.Unlock()
	defer func() {
		if r := recover(); r != nil {
			s.fail("internal_error")
		}
	}()
	if !s.loaded {
		found, err := s.store.load(&s.known)
		if err != nil {
			s.log("the record of start entries cannot be kept: %v", err)
			s.store.file = ""
		}
		s.fresh = s.known.Entries == nil
		s.loaded, s.stopped = true, !s.fresh
		if found == savedChanged || found == savedGone {
			s.touched(found)
		}
	}
	list, err := s.list()
	if err != nil {
		s.fail("places_unreadable")
		return
	}
	if len(list.entries) > maxStartEntries {
		list.entries = list.entries[:maxStartEntries]
		list.unread = append(list.unread, "more than 50000 entries")
		list.scopes = map[string]bool{} // what is left out did not disappear
	}
	paths := make(map[string]bool, len(list.entries))
	for _, e := range list.entries {
		paths[filepath.ToSlash(e.path)] = true
	}
	s.mu.Lock()
	s.folders, s.paths = list.folders, paths
	s.mu.Unlock()
	now := s.now()
	dirty := false
	if s.fresh {
		s.fresh = false
		s.known = savedStarts{Since: now.UTC(), Scopes: map[string]bool{}, Entries: map[string]savedStart{}}
		for _, e := range list.entries {
			s.learn(e)
		}
		maps.Copy(s.known.Scopes, list.scopes)
		dirty = true
		s.log("learned %d entries that start programs by themselves; changes are reported from now on", len(s.known.Entries))
	} else {
		dirty = s.compare(list, now)
	}
	s.stopped = false
	if dirty {
		touched, err := s.store.save(s.known)
		if touched {
			s.touched(savedChanged)
		}
		if err != nil {
			s.log("the record of start entries was not saved: %v", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, since := now.UTC(), s.known.Since
	s.status.LastCheck, s.status.Since, s.status.Saved = &at, &since, s.store.file != ""
	s.status.State, s.status.Reason, s.status.Entries, s.status.Unread = "observed", "", len(s.known.Entries), list.unread
	if len(list.unread) > 0 {
		s.status.State, s.status.Reason = "degraded", "some_places_unreadable"
	}
}

func (s *startWatch) fail(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status.State, s.status.Reason = "degraded", reason
}

// compare reports what changed since the last look and remembers it.
func (s *startWatch) compare(list startList, now time.Time) (dirty bool) {
	present := make(map[string]bool, len(list.entries))
	var changes []startChange
	for _, e := range list.entries {
		id := e.id()
		if present[id] {
			continue
		}
		present[id] = true
		old, seen := s.known.Entries[id]
		if seen && old.Hash == e.hash() {
			delete(s.held, id)
			continue
		}
		c := startChange{startEntry: e, isNew: !seen, first: !s.known.Scopes[e.scope]}
		if seen && old.Owner != e.owner {
			c.oldOwner = cmp.Or(old.Owner, "unknown")
		}
		for _, l := range e.lines {
			if !seen || !slices.Contains(old.Lines, s.store.mark(l.text)) {
				c.added = append(c.added, l)
			}
		}
		if s.writer != nil {
			c.writer = s.writer(e.path)
		}
		changes = append(changes, c)
	}
	for id, old := range s.known.Entries {
		if !present[id] && list.scopes[old.Scope] {
			delete(s.known.Entries, id)
			dirty = true
			s.mu.Lock()
			s.status.Removed++
			s.mu.Unlock()
		}
	}
	if len(changes) > 0 {
		done := s.judge(changes, now)
		for _, c := range done {
			s.learn(c.startEntry)
			delete(s.held, c.id())
		}
		dirty = dirty || len(done) > 0
	}
	for scope := range list.scopes {
		if !s.known.Scopes[scope] {
			s.known.Scopes[scope], dirty = true, true
		}
	}
	return dirty
}

type gradedStart struct {
	startChange
	severity core.Severity
	why      string
	program  string
	origin   fileOrigin
	packaged bool // the whole entry is as a package brought it
	quiet    bool
}

// judge reports the changes and returns those that are settled.
func (s *startWatch) judge(changes []startChange, now time.Time) (done []startChange) {
	paths := map[string]bool{}
	for _, c := range changes {
		paths[cmp.Or(c.file, c.path)] = true
		if p := s.programPath(c); p != "" {
			paths[p] = true
		}
	}
	origins := s.origins(slices.Sorted(maps.Keys(paths)))
	busy := s.busy != nil && s.busy()
	var all []gradedStart
	for _, c := range changes {
		g := s.grade(c, origins)
		if busy && !g.packaged && !g.quiet && g.severity < core.SeverityHigh {
			// The package's own list is written at the end of the installation.
			if s.held == nil {
				s.held = map[string]time.Time{}
			}
			since, waits := s.held[c.id()]
			if !waits {
				since = now
				s.held[c.id()] = now
			}
			if now.Sub(since) < maxStartHold {
				continue
			}
		}
		done = append(done, c)
		all = append(all, g)
	}
	s.tell(all)
	return done
}

var (
	// Started through one of these, the file named after it is what counts.
	launcher = regexp.MustCompile(`(?i)^((ba|da|z|k|c|tc|a|fi)?sh|busybox|toybox|env|nohup|setsid|timeout|nice|ionice|chrt|taskset|stdbuf|xargs|find|[gmn]?awk|sed|tar|socat|n?cat|nc|netcat|ssh|scp|sftp|rsync|curl|wget|script|screen|tmux|watch|flock|run-parts|sudo|doas|su|runuser|chroot|unshare|nsenter|systemd-run|at|batch|openssl|gdb|strace|ltrace|ld[-.\w]*\.so[.\d]*|java|javaw|dotnet|mono|expect|tclsh\S*|osascript|open|launchctl|python[\d.]*w?|pythonw|pyw?|perl[\d.]*|ruby[\d.]*|php[\d.]*|node|nodejs|deno|bun|lua\w*|docker|podman|git|make|cp|mv|install|dd|tee|ln|chmod|chown|useradd|usermod|passwd|chpasswd|cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|regsvcs|regasm|installutil|msbuild|msiexec|forfiles|pcalua|conhost|explorer|schtasks|wmic|certutil|bitsadmin|control|cmstp|odbcconf|reg|net1?|sc|start|svchost|dllhost|hh|ftp|bash|wsl)(\.exe)?$`)

	openUnixFolder    = regexp.MustCompile(`(?i)(^|["'=:\s(,])(/private)?/+(tmp|var/tmp|dev/shm|run/user/\d+|run/lock|var/crash|var/folders|users/shared)/`)
	openWindowsFolder = regexp.MustCompile(`(?i)\\(temp|tmp)\\|\\users\\public\\|\\downloads\\|\\perflogs\\|\$recycle\.bin\\|\\windows\\(tasks|tracing|debug)\\[^\\]+$|%(temp|tmp|public)%\\`)
	hiddenSystemPlace = regexp.MustCompile(`^/(usr|etc|var|opt|lib\w*|s?bin|srv)/([^/]+/)*\.[^/.][^/]*`)
	outputTo          = regexp.MustCompile(`\d?>>?\s*\S+`)
	// Setup programs of Windows leave this behind. It removes their own unpacked files and starts nothing.
	removesUnpacked = regexp.MustCompile(`(?i)^rundll32(\.exe)? +(c:\\windows\\system32\\)?advpack\.dll,delnoderundll32 +"[^"]+\\ixp\d+\.tmp\\?"$`)
	// Updates leave such a command behind for the next sign-in. Only one plain path,
	// so that no second command and no other folder fits in.
	removesOwnCopy = regexp.MustCompile(`(?i)^"?[a-z]:\\windows\\system32\\cmd\.exe"? /q /c (del|rmdir|rd)( /[qs]){1,2} "[a-z]:\\users\\[^\\"%^!&|<>*?/]+\\appdata\\(local|locallow|roaming)(\\[\w ()+,@{}~-][\w .()+,@{}~-]*)+"$`)
	assignsFirst   = regexp.MustCompile(`^([A-Za-z_]\w*=("[^"]*"|'[^']*'|\S*)\s+)+`)
)

// startedProgram returns the program at the start of a command.
func startedProgram(command string) string {
	command = strings.TrimLeft(strings.TrimSpace(command), "-@:+!|") // marks of systemd
	command = assignsFirst.ReplaceAllString(command, "")
	for _, quote := range []string{`"`, `'`} {
		if rest, ok := strings.CutPrefix(command, quote); ok {
			program, _, _ := strings.Cut(rest, quote)
			return program
		}
	}
	lower := strings.ToLower(command)
	for _, ending := range []string{".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".scr", ".vbs", ".ps1", ".js"} {
		// Windows allows blanks in the path without quotes.
		if at := strings.Index(lower, ending); at > 0 && strings.Contains(command[:at], `\`) && (at+len(ending) == len(lower) || lower[at+len(ending)] == ' ' || lower[at+len(ending)] == ',') {
			return command[:at+len(ending)]
		}
	}
	program, _, _ := strings.Cut(command, " ")
	return strings.TrimRight(program, ";")
}

func (c startChange) command() string {
	if c.place == placeAt { // what was asked for comes after the preparation
		for _, l := range slices.Backward(c.lines) {
			if l.command != "" {
				return l.command
			}
		}
	}
	for _, l := range c.added {
		if l.command != "" {
			return l.command
		}
	}
	for _, l := range c.lines {
		if l.command != "" {
			return l.command
		}
	}
	return ""
}

func (s *startWatch) programPath(c startChange) string {
	program := cmp.Or(c.program, startedProgram(c.command()))
	if program != "" && s.resolve != nil {
		program = s.resolve(program)
	}
	return program
}

// startsOpenFile is true when the command starts something from a folder where
// everybody can put files. Writing a log there is ordinary.
func startsOpenFile(command string) bool {
	command = outputTo.ReplaceAllString(command, " ")
	program := startedProgram(command)
	open := func(s string) bool {
		return openUnixFolder.MatchString(plainPaths(s)) || openWindowsFolder.MatchString(strings.ReplaceAll(s, "/", `\`))
	}
	if open(program) {
		return true
	}
	return launcher.MatchString(baseName(program)) && open(command)
}

// badStart names what in a command has no ordinary reason in a start entry.
func badStart(command string, detector *ProcessMonitor) (why string, severity core.Severity) {
	command, _ = core.ScanText(command, core.ShortText)
	if command == "" || removesUnpacked.MatchString(command) || removesOwnCopy.MatchString(command) {
		return "", 0
	}
	program := startedProgram(command)
	switch name := programName(program); {
	case detector.IsReverseShell(command), networkFlow(command) == netProgram:
		return "It hands a shell to another computer.", core.SeverityHigh
	case gradeLoadPath(command) >= core.SeverityHigh:
		return "It puts a library from an open folder into other programs.", core.SeverityHigh
	case startsOpenFile(command):
		return "It starts a file from a folder where everybody can put files.", core.SeverityHigh
	case hiddenSystemPlace.MatchString(plainPaths(program)):
		return "The program lies hidden in a system folder.", core.SeverityHigh
	case isEncodedPowerShell(name, command):
		return "The command is encoded, so that nobody can read it.", core.SeverityHigh
	case slices.Contains([]string{"mshta", "regsvr32", "rundll32"}, name) && detector.IsLOLBin(name, command, "").Detected,
		slices.Contains([]string{"powershell", "pwsh", "cmd"}, name) && downloadToMemory.MatchString(command):
		return "It loads its program from the network each time.", core.SeverityHigh
	}
	if found, _ := detector.PipedDownload(command, ""); found {
		return "It loads its program from the network each time.", core.SeverityHigh
	}
	for _, a := range attackCommands {
		if a.severity > severity && a.in(command, "") {
			why, severity = a.title+". "+a.why, a.severity
		}
	}
	return why, severity
}

var (
	passiveUnit      = regexp.MustCompile(`\.(timer|mount|automount|socket|path)$`)
	downloadToMemory = regexp.MustCompile(`(?i)(downloadstring|invoke-restmethod|\birm\b|invoke-webrequest|\biwr\b).*(\biex\b|invoke-expression)|(\biex\b|invoke-expression).*(downloadstring|invoke-restmethod|\birm\b|invoke-webrequest|\biwr\b)`)
	signInHelpers    = regexp.MustCompile(`(?i)\\(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker|logonui|userinit|winlogon)\.exe(\\|$)`)
)

func (s *startWatch) grade(c startChange, origins map[string]fileOrigin) gradedStart {
	g := gradedStart{startChange: c, severity: core.SeverityMedium, program: s.programPath(c)}
	g.origin = origins[g.program]
	entryFrom := origins[cmp.Or(c.file, c.path)]
	g.packaged = entryFrom.intact
	if g.origin.text == "" || g.packaged {
		g.origin = entryFrom
	}
	command := c.command()
	for _, l := range append([]startLine{{command: c.startEntry.program}}, c.added...) {
		if l.command == "" {
			continue
		}
		why, severity := badStart(l.command, startDetector)
		// Also in a package: none of these has an ordinary reason.
		if severity >= core.SeverityHigh {
			g.severity, g.why, g.packaged = severity, why, false
			return g
		}
		if severity > 0 && g.why == "" && !g.packaged {
			g.why = why
		}
	}
	switch {
	case c.ordinary:
		g.quiet = true
	case g.packaged:
		g.severity, g.why = core.SeverityLow, "It is unchanged since the package brought it."
	case c.writer != nil && c.writer.server:
		g.severity, g.why = core.SeverityHigh, "A server program wrote it. That happens after a break-in."
	case c.oldOwner != "":
		g.why = "Its owner was " + startText(c.oldOwner, 100) + " before, and the owner decides what starts."
	case len(c.added) == 0 && !c.isNew && !c.loose && c.startEntry.program == "":
		g.quiet = c.place != placeSignIn // only something was taken out
		g.why = "A rule was taken out. These rules decide who may sign in."
	case c.place == placePreload:
		g.severity, g.why = core.SeverityHigh, "Linux loads this library into every program that starts. Almost nothing needs this."
	case c.place == placeDebugger && signInHelpers.MatchString(c.path):
		g.severity, g.why = core.SeverityHigh, "This program can be started before anybody signs in, so this opens a back door."
	case c.place == placeWinlogon, c.place == placeEveryProgram, c.place == placeSignInLibrary:
		if !g.origin.intact {
			g.severity, g.why = core.SeverityHigh, "Windows starts it with every sign-in or in every program. Almost nothing needs this."
		}
	case c.place == placeSignIn && c.writer != nil && c.writer.packages && command == "":
		g.severity, g.why = core.SeverityLow, "The tool that manages these rules wrote it."
	case command == "" && passiveUnit.MatchString(c.path):
		g.severity, g.why = core.SeverityLow, "It starts no program by itself."
	case c.place == placeKeys && !c.partial:
		g.severity, g.why = core.SeverityLow, "Whoever has this key can sign in without a password. Check that you know it."
	case removesOwnCopy.MatchString(command) && c.place == placeRunKey && strings.HasPrefix(c.path, `HKU\`) && strings.HasSuffix(strings.ToLower(c.path), `\runonce`):
		g.severity, g.why = core.SeverityLow, "It only removes files from the folder in which programs of this person keep their data, as an update does once."
	case g.why != "":
	case c.partial:
		g.why = "It is too large to be read in full, and a command can hide in the rest."
	case c.loose:
		g.why = "Other accounts can change it, and so decide what starts."
	case g.origin.intact && !launcher.MatchString(baseName(g.program)) && !openUnixFolder.MatchString(command) && !openWindowsFolder.MatchString(command):
		g.severity, g.why = core.SeverityLow, "The program itself is unchanged since its maker shipped it."
	case c.personal && c.place == placeShell:
		g.severity, g.why = core.SeverityLow, "People and their tools change these files often."
	case c.linked:
		g.severity, g.why = core.SeverityLow, "It switches on something that was already there."
	default:
		g.why = "Check who set it up."
	}
	if c.first && g.severity < core.SeverityHigh {
		g.severity = min(g.severity, core.SeverityLow)
	}
	return g
}

var startDetector = NewProcessMonitor()

// tell raises one alert for each cause.
func (s *startWatch) tell(all []gradedStart) {
	all = s.withoutEchoes(all, s.now())
	groups := map[string][]gradedStart{}
	var order []string
	count := func(c *uint64, n int) {
		s.mu.Lock()
		*c += uint64(n) // #nosec G115 -- a count is never negative.
		s.mu.Unlock()
	}
	for _, g := range all {
		if g.quiet {
			continue
		}
		key := "file\x00" + cmp.Or(g.file, g.path) + "\x00" + g.name
		switch {
		case g.packaged:
			key = "package"
		case g.severity == core.SeverityLow && g.place != placeKeys && !g.first:
			key = "low\x00" + g.place
		case g.first && g.severity < core.SeverityHigh:
			key = "first\x00" + g.scope
		case g.program != "" && !launcher.MatchString(baseName(g.program)):
			key = "program\x00" + g.program
		}
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], g)
	}
	slices.SortStableFunc(order, func(a, b string) int { return int(worst(groups[b])) - int(worst(groups[a])) })
	while := ""
	if s.stopped {
		while = " This happened while 1-SEC was not running."
	}
	var rest []gradedStart
	shown := 0
	for _, key := range order {
		group := groups[key]
		slices.SortStableFunc(group, func(a, b gradedStart) int {
			return cmp.Or(int(b.severity)-int(a.severity), boolOrder(a.linked, b.linked))
		})
		top := group[0]
		switch {
		case key == "package":
			count(&s.status.Packages, len(group))
			s.report(core.SeverityLow, "Package Changed What Starts By Itself", "persistence_created",
				fmt.Sprintf("%s set up or changed %d entries: %s. Each is unchanged since the package brought it.%s", packageNames(group), len(group), nameStarts(group), while), top.startChange, top.origin)
			continue
		case strings.HasPrefix(key, "first\x00"):
			s.report(core.SeverityLow, "Start Entries Of A New Place", "persistence_created",
				fmt.Sprintf("1-SEC looked at %s for the first time and found %d entries that start programs: %s. Check them if you do not know this account.%s", cmp.Or(scopeName(top.scope), "a place"), len(group), nameStarts(group), while), top.startChange, top.origin)
			continue
		}
		if shown >= maxStartAlerts {
			rest = append(rest, group...)
			continue
		}
		shown++
		count(&s.status.Reported, 1)
		s.report(top.severity, startTitle(top), startType(top), describeStart(top, group[1:])+while, top.startChange, top.origin)
	}
	if len(rest) > 0 {
		count(&s.status.Reported, 1)
		s.report(worst(rest), "Many Programs Set To Start By Themselves", "persistence_created",
			fmt.Sprintf("%d more entries were added or changed at the same time: %s.%s", len(rest), nameStarts(rest), while), rest[0].startChange, rest[0].origin)
	}
}

type toldStart struct {
	at       time.Time
	severity core.Severity
}

// withoutEchoes leaves out what only follows from an entry that was reported
// lately: the link that switches a new unit on, and the login item that macOS
// makes for a launch item. Both start exactly what the first alert named.
func (s *startWatch) withoutEchoes(all []gradedStart, now time.Time) []gradedStart {
	maps.DeleteFunc(s.told, func(_ string, t toldStart) bool { return now.Sub(t.at) > startMemory })
	if s.told == nil {
		s.told = map[string]toldStart{}
	}
	echo := func(g gradedStart, key string) bool {
		t, seen := s.told[key]
		return seen && g.severity <= t.severity
	}
	item := func(g gradedStart) string {
		label := g.name
		if g.place == placeLoginItem {
			_, label, _ = strings.Cut(label, ".") // the kind comes first
		}
		if label == "" || g.program == "" || g.place != placeLoginItem && g.place != placeLaunch {
			return ""
		}
		return "item\x00" + label + "\x00" + g.program
	}
	file := func(g gradedStart) string { return "file\x00" + cmp.Or(g.file, g.path) }
	all = slices.DeleteFunc(slices.Clone(all), func(g gradedStart) bool { return item(g) != "" && echo(g, item(g)) })
	for _, g := range all {
		if g.quiet || g.packaged || g.linked {
			continue
		}
		for _, key := range []string{file(g), item(g)} {
			if key != "" {
				s.told[key] = toldStart{now, max(g.severity, s.told[key].severity)}
			}
		}
	}
	return slices.DeleteFunc(all, func(g gradedStart) bool { return g.linked && !g.packaged && echo(g, file(g)) })
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func worst(group []gradedStart) (severity core.Severity) {
	for _, g := range group {
		severity = max(severity, g.severity)
	}
	return severity
}

func startTitle(g gradedStart) string {
	switch {
	case g.severity >= core.SeverityHigh:
		return "Suspicious Program Set To Start By Itself"
	case g.place == placeKeys:
		return "List Of Accepted Keys Changed"
	case g.isNew:
		return "New Program Starts By Itself"
	}
	return "What Starts By Itself Was Changed"
}

func startType(g gradedStart) string {
	switch {
	case g.place == placeKeys:
		return "sensitive_file_change"
	case g.severity >= core.SeverityHigh:
		return "malicious_persistence"
	}
	return "persistence_created"
}

func scopeName(scope string) string {
	if home, ok := strings.CutPrefix(scope, "home:"); ok {
		return "the settings in " + home
	}
	return scope
}

func nameStarts(group []gradedStart) string {
	var names []string
	for _, g := range group[:min(len(group), 5)] {
		name := g.path
		if g.name != "" {
			name += " (" + g.name + ")"
		}
		names = append(names, startText(name, 200))
	}
	if len(group) > 5 {
		names = append(names, fmt.Sprintf("and %d more", len(group)-5))
	}
	return strings.Join(names, ", ")
}

func packageNames(group []gradedStart) string {
	var names []string
	for _, g := range group {
		if !slices.Contains(names, g.origin.text) {
			names = append(names, g.origin.text)
		}
	}
	slices.Sort(names)
	if len(names) > 5 {
		names = append(names[:5:5], fmt.Sprintf("and %d more", len(names)-5))
	}
	text := strings.Join(names, ", ")
	return strings.ToUpper(text[:1]) + text[1:]
}

func startText(s string, limit int) string {
	return truncate(cleanProcessText(core.RedactCommandLine(s), limit*4), limit)
}

// describeStart says what was set up, where, by whom and what it starts.
func describeStart(g gradedStart, also []gradedStart) string {
	var b strings.Builder
	change := "was changed"
	if g.isNew {
		change = "is new"
	}
	fmt.Fprintf(&b, "%s %s", g.place, startText(g.path, 300))
	if g.name != "" {
		fmt.Fprintf(&b, " (%s)", startText(g.name, 100))
	}
	b.WriteString(" " + change + ".")
	if g.place == placeKeys {
		for _, l := range g.added[:min(len(g.added), 3)] {
			b.WriteString(" Key: " + startText(l.text, 200) + ".")
		}
	} else if command := g.command(); command != "" {
		b.WriteString(" It starts: " + startText(command, 300) + ".")
	}
	if n := len(g.added); n > 1 && g.place != placeKeys && !g.isNew {
		fmt.Fprintf(&b, " %d lines were added.", n)
	}
	if g.program != "" && g.origin.text != "" {
		fmt.Fprintf(&b, " Program: %s, %s.", startText(g.program, 200), g.origin.text)
	} else if g.program != "" && strings.ContainsAny(g.program, `/\`) {
		fmt.Fprintf(&b, " Program: %s, maker unknown.", startText(g.program, 200))
	}
	if g.owner != "" {
		b.WriteString(" Owner: " + startText(g.owner, 100) + ".")
	}
	if g.account != "" {
		b.WriteString(" Runs as: " + startText(g.account, 100) + ".")
	}
	if g.writer != nil {
		fmt.Fprintf(&b, " Written by %s (account %s, parent %s).", startText(g.writer.name, 100), cmp.Or(g.writer.account, "unknown"), cmp.Or(startText(g.writer.parent, 100), "unknown"))
	}
	if len(also) > 0 {
		b.WriteString(" Also: " + nameStarts(also) + ".")
	}
	b.WriteString(" " + g.why + " MITRE ATT&CK " + cmp.Or(startTechnique[g.place], "T1547") + ".")
	return b.String()
}

// Places, as alerts name them.
const (
	placeCron          = "Cron table"
	placeCronScript    = "Cron script"
	placeAt            = "Planned job (at)"
	placeUnit          = "Systemd unit"
	placeBootScript    = "Boot script"
	placeShell         = "Shell start file"
	placeKeys          = "Accepted SSH keys"
	placeSSHScript     = "SSH start script"
	placePreload       = "Library for every program"
	placeLibraryPath   = "Library folder list"
	placeDevice        = "Device rule (udev)"
	placeSignIn        = "Sign-in rules (PAM)"
	placeDesktop       = "Desktop start entry"
	placeMessage       = "Sign-in message script"
	placeNetwork       = "Network change script"
	placeModule        = "Kernel module list"
	placeLaunch        = "Launch item"
	placeLoginItem     = "Login item"
	placeRunKey        = "Run key"
	placeService       = "Windows service"
	placeDriver        = "Windows driver"
	placeTask          = "Scheduled task"
	placeStartup       = "Startup folder"
	placeWinlogon      = "Windows sign-in setting"
	placeDebugger      = "Start of another program redirected"
	placeEveryProgram  = "Library for every Windows program"
	placeSignInLibrary = "Library of the Windows sign-in service"
	placeWMI           = "WMI subscription"
)

var startTechnique = map[string]string{
	placeCron: "T1053.003", placeCronScript: "T1053.003", placeAt: "T1053.002", placeUnit: "T1543.002, T1053.006",
	placeBootScript: "T1037.004", placeShell: "T1546.004", placeKeys: "T1098.004", placeSSHScript: "T1546.004",
	placePreload: "T1574.006", placeLibraryPath: "T1574.006", placeDevice: "T1546.017", placeSignIn: "T1556.003",
	placeDesktop: "T1547.013", placeMessage: "T1037", placeNetwork: "T1037", placeModule: "T1547.006",
	placeLaunch: "T1543.001, T1543.004", placeLoginItem: "T1547.015", placeRunKey: "T1547.001", placeService: "T1543.003",
	placeDriver: "T1543.003", placeTask: "T1053.005", placeStartup: "T1547.001", placeWinlogon: "T1547.004",
	placeDebugger: "T1546.012", placeEveryProgram: "T1546.010, T1546.009", placeSignInLibrary: "T1547.002, T1547.005, T1556.002", placeWMI: "T1546.003",
}

// startStartWatch begins the watch. Reading all places can take seconds, so the
// first look runs beside the start of the engine.
func (w *Watcher) startStartWatch(ctx context.Context, settings startSettings, cfg *core.Config) {
	w.starts = nil
	if !settings.enabled {
		return
	}
	host, _ := os.Hostname()
	s := newStartWatch()
	s.store = openSavedState(cfg, "start-entries")
	s.log = func(format string, args ...any) { w.logger.Info().Msgf(format, args...) }
	s.touched = func(found string) { w.reportTouched("start entries", s.store.file, found) }
	s.writer = w.writers.of
	s.report = func(severity core.Severity, title, alertType, text string, c startChange, origin fileOrigin) {
		w.reportStart(host, severity, title, alertType, text, c, origin)
	}
	w.starts = s
	go s.run(ctx, settings.poll)
}

var oneLook sync.Mutex

// listTogether lets only one watch look at a time: what they keep between two
// looks is shared.
func listTogether() (startList, error) {
	oneLook.Lock()
	defer oneLook.Unlock()
	return listStartEntries()
}

func newStartWatch() *startWatch {
	return &startWatch{
		list: listTogether, origins: fileOrigins, busy: packagesBusy, resolve: findProgram, now: time.Now,
		wake: make(chan struct{}, 1), done: make(chan struct{}), status: StartWatchStatus{State: "starting"},
		report: func(core.Severity, string, string, string, startChange, fileOrigin) {}, touched: func(string) {}, log: func(string, ...any) {},
		store: &savedState{},
	}
}

// reportStart raises the alert, with the fields that other sources of such
// entries use, unless one of them reported this entry a moment ago.
func (w *Watcher) reportStart(host string, severity core.Severity, title, alertType, text string, c startChange, origin fileOrigin) {
	event := core.NewSecurityEvent(ModuleName, c.kind, severity, title)
	event.Source, event.ObservationOnly = startWatchSource, true
	set := func(key, value string) {
		if value != "" {
			event.Details[key] = value
		}
	}
	command := c.command()
	set("place", c.place)
	set("path", cleanProcessText(c.path, maxProcessPathBytes))
	set("name", cleanProcessText(cmp.Or(c.name, baseName(c.path)), maxProcessNameBytes))
	set("command", startText(command, 2048))
	set("program", cleanProcessText(cmp.Or(c.program, startedProgram(command)), maxProcessPathBytes))
	set("owner", c.owner)
	set("user", c.account)
	set("origin", origin.text)
	set("host_id", host)
	set("action", map[bool]string{true: "created", false: "changed"}[c.isNew])
	if c.writer != nil {
		set("process_name", cleanProcessText(c.writer.name, maxProcessNameBytes))
		set("writer_account", c.writer.account)
	}
	if w.startSeen.again("watch", settingKey(host, c.path+`\`+c.name, command), "", severity) ||
		w.startSeen.again("watch", startKey(event), startProgramKey(event), severity) || w.startSeen.again("watch", "file\x00"+filepath.ToSlash(c.path), "", severity) {
		return
	}
	w.pipeline.CheckLocal(event)
	w.raiseAlert(event, severity, title, text, alertType)
}

// seenStarts remembers start entries that were just reported, whichever
// sensor saw them: this watch, the event log of Windows or another tool.
type seenStarts struct {
	mu   sync.Mutex
	last *lru.Cache[string, seenStart]
}

type seenStart struct {
	at       time.Time
	sensor   string
	program  string
	severity core.Severity
}

func newSeenStarts() *seenStarts {
	last, _ := lru.New[string, seenStart](4096) // fails only for a size below one
	return &seenStarts{last: last}
}

// again is true when another sensor reported this entry already. Two sensors
// often differ between Low and Medium for the same ordinary entry, and that is
// one alert. A High finding is dropped only after one that was High too.
func (s *seenStarts) again(sensor, key, program string, severity core.Severity) bool {
	if s == nil || key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	old, seen := s.last.Get(key)
	if seen && old.sensor != sensor && now.Sub(old.at) < startMemory && (old.program == program || old.program == "" || program == "") &&
		(severity < core.SeverityHigh || old.severity >= core.SeverityHigh) {
		return true
	}
	s.last.Add(key, seenStart{at: now, sensor: sensor, program: program, severity: severity})
	return false
}

var taskNamed = regexp.MustCompile(`(?i)(?:/tn|-taskname)[\s:]+(?:"([^"]+)"|'([^']+)'|(\S+))`)

// noteTaskCommand remembers a task whose command raised an alert, so that the
// task itself does not raise a second one.
func (w *Watcher) noteTaskCommand(event *core.SecurityEvent, line string) {
	m := taskNamed.FindStringSubmatch(line)
	if m == nil {
		return
	}
	host := firstStringDetail(event, "host_id", "hostname")
	w.startSeen.again("command", entryKey("task", host, m[1]+m[2]+m[3]), "", core.SeverityHigh)
}

// settingKey stands for one value of the registry with all that is in it.
func settingKey(host, path, value string) string {
	if !strings.HasPrefix(path, `HK`) || value == "" {
		return ""
	}
	return entryKey("value", host, path+"\x00"+value)
}

func entryKey(kind, host, name string) string {
	host, _, _ = strings.Cut(host, ".")
	return strings.ToLower(kind + "\x00" + host + "\x00" + strings.TrimLeft(name, `\`))
}

// startKey names an entry in the same way for every source. It is empty for
// kinds that only one source sees.
func startKey(event *core.SecurityEvent) string {
	kind, name := "", firstStringDetail(event, "name", "service_name", "task_name")
	path := strings.ToLower(getStringDetail(event, "path"))
	place := strings.ToLower(firstStringDetail(event, "place", "mechanism", "persistence_type"))
	registry := strings.HasPrefix(path, `hklm\`) || strings.HasPrefix(path, `hku\`)
	switch {
	case event.Type == "scheduled_task":
		kind = "task"
	case event.Type == "windows_service": // from the event log of Windows
		kind = "service"
	// Sysmon writes the value at the end of the path, the watch beside it.
	case event.Type == "registry_change" && !strings.Contains(path, `\services\`):
		kind, name = "registry", path
	case event.Type == "startup_item" && registry:
		kind, name = "registry", path+`\`+name
	case strings.Contains(place, "service"), strings.Contains(place, "driver"), strings.Contains(path, `\services\`):
		kind = "service"
		if _, below, ok := strings.Cut(path, `\services\`); ok {
			name, _, _ = strings.Cut(below, `\`)
		}
	case event.Type == "registry_run_key":
		kind = "run"
	case event.Type == "wmi_subscription":
		kind = "wmi"
	}
	if kind == "" || name == "" {
		return ""
	}
	return entryKey(kind, firstStringDetail(event, "host_id", "hostname"), name)
}

// startProgramKey is the program in the shortest form that all sources share:
// one writes %SystemRoot%\x.exe where another writes C:\Windows\x.exe.
func startProgramKey(event *core.SecurityEvent) string {
	command := firstStringDetail(event, "command", "service_file", "image_path", "task_command")
	return strings.TrimSuffix(strings.ToLower(baseName(startedProgram(command))), ".exe")
}
