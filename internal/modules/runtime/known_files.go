package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/knownbad"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	knownFileQueue = 512
	listLookDelay  = 30 * time.Second
)

// KnownFileStatus shows how many files were compared with the operator's lists.
type KnownFileStatus struct {
	Entries  int    `json:"known_hashes"`
	Ignored  int    `json:"unusable_lines,omitempty"`
	Checked  uint64 `json:"files_checked"`
	Found    uint64 `json:"files_found"`
	Skipped  uint64 `json:"files_skipped"` // too large, empty, or not a plain file
	Failed   uint64 `json:"files_failed"`  // could not be read or checked
	NotAsked uint64 `json:"queue_full"`
	Problem  string `json:"last_problem,omitempty"`
	Feeds    bool   `json:"threat_feeds,omitempty"` // checksums of the threat feeds count too
	ReadAt   string `json:"lists_read_at,omitempty"`
}

type knownFiles struct {
	cfg     knownbad.Config
	checker *knownbad.Checker // under mu, because a changed list makes a new one
	queue   chan knownFileJob
	done    chan struct{}
	seen    *lru.Cache[string, harmlessFile]
	report  func(knownFileJob, knownbad.Result)
	unread  func(reason string) // a changed list cannot be used

	loaded, looked string // the state of the lists that were read, and that were seen last

	mu     sync.Mutex
	status KnownFileStatus
}

type knownFileJob struct {
	event *core.SecurityEvent
	path  string           // as people know it
	open  string           // where it can be read now
	pid   string           // of a program that this engine saw start from it
	own   bool             // a sensor of this engine named the file, not another tool
	feed  *core.ListedFile // the threat feed that lists it, when no own list does
}

type knownFileState struct {
	size    int64
	written time.Time
	changed int64 // by anybody in any way; a program cannot easily set this time back
	number  uint64
}

// harmlessFile keeps the checksums, because a threat feed can list them later.
type harmlessFile struct {
	knownFileState
	sums []string
}

// parseKnownFiles reads known_bad_files. It returns nil when it is not set.
func parseKnownFiles(settings map[string]interface{}) (*knownbad.Config, error) {
	raw, set := settings["known_bad_files"]
	if !set || raw == nil {
		return nil, nil
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("known_bad_files must hold settings such as lists")
	}
	cfg := &knownbad.Config{}
	texts := func(key string, v any) ([]string, error) {
		list, ok := v.([]interface{})
		if !ok {
			return nil, fmt.Errorf("known_bad_files.%s must be a list of files", key)
		}
		var out []string
		for _, item := range list {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, fmt.Errorf("known_bad_files.%s must be a list of files", key)
			}
			out = append(out, s)
		}
		return out, nil
	}
	var err error
	for key, v := range m {
		switch key {
		case "lists":
			cfg.Lists, err = texts(key, v)
		case "yara_rules":
			cfg.YaraRules, err = texts(key, v)
		case "yara_program":
			if cfg.YaraProgram, ok = v.(string); !ok {
				err = errors.New("known_bad_files.yara_program must be the path of a program")
			}
		case "max_file_mb":
			n, ok := v.(int)
			if !ok || n < 1 || n > 1024 {
				err = errors.New("known_bad_files.max_file_mb must be a whole number from 1 to 1024")
			}
			cfg.MaxFile = int64(n) << 20
		default:
			err = fmt.Errorf("unknown setting known_bad_files.%s", key)
		}
		if err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// ValidateKnownFiles reads the lists and rules the way the engine does.
func ValidateKnownFiles(settings map[string]interface{}) error {
	cfg, err := parseKnownFiles(settings)
	if err != nil || cfg == nil {
		return err
	}
	if _, err = knownbad.Open(*cfg); err != nil {
		return fmt.Errorf("known_bad_files: %w", err)
	}
	return nil
}

func (w *Watcher) startKnownFiles(settings map[string]interface{}, feeds bool) error {
	w.known = nil // a restart may have other settings
	cfg, err := parseKnownFiles(settings)
	if err != nil || cfg == nil && !feeds {
		return err
	}
	if cfg == nil {
		cfg = &knownbad.Config{}
	}
	cfg.AllSums = feeds
	loaded := listMarks(*cfg) // before reading, so that no change is missed
	checker, err := knownbad.Open(*cfg)
	if err != nil {
		return fmt.Errorf("known_bad_files: %w", err)
	}
	k := &knownFiles{cfg: *cfg, queue: make(chan knownFileJob, knownFileQueue), done: make(chan struct{}), report: w.reportKnownFile, unread: w.reportUnreadList, loaded: loaded, looked: loaded}
	k.status.Feeds = feeds
	k.seen, _ = lru.New[string, harmlessFile](20000)
	k.use(checker)
	w.known = k
	go k.run(w.ctx)
	return nil
}

func feedsAreSet(cfg *core.Config) bool {
	return cfg.IsModuleEnabled("network_guardian") && cfg.GetModuleSetting("network_guardian", "threat_feed", nil) != nil
}

func (k *knownFiles) use(checker *knownbad.Checker) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.checker = checker
	k.status.Entries, k.status.Ignored = checker.Entries, checker.Ignored
	if len(k.cfg.Lists) > 0 {
		k.status.ReadAt = time.Now().UTC().Format(time.RFC3339)
	}
}

func (k *knownFiles) lists() *knownbad.Checker {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.checker
}

// listMarks tells one state of the lists and rules from another.
func listMarks(cfg knownbad.Config) string {
	var marks strings.Builder
	for _, path := range append(append([]string{}, cfg.Lists...), cfg.YaraRules...) {
		if info, err := os.Stat(path); err != nil {
			marks.WriteString("none|")
		} else {
			changed, number := lastChange(path, info)
			fmt.Fprintf(&marks, "%d %d %d %d|", info.Size(), info.ModTime().UnixNano(), changed, number)
		}
	}
	return marks.String()
}

// reread takes a changed list. One that changed since the last look may still
// be written, so it waits for the next. A list that cannot be used leaves the
// last good ones in place.
func (k *knownFiles) reread() {
	now := listMarks(k.cfg)
	if still := now == k.looked; !still || now == k.loaded {
		k.looked = now
		return
	}
	k.loaded = now // one try for each state of the files
	checker, err := knownbad.Open(k.cfg)
	if err != nil {
		reason := core.PlainText(err.Error(), 300)
		k.mu.Lock()
		k.status.Problem = reason
		k.mu.Unlock()
		k.unread(reason)
		return
	}
	k.use(checker)
	k.seen.Purge() // what was harmless can be on the new list
}

func (w *Watcher) reportUnreadList(reason string) {
	w.logger.Warn().Str("reason", reason).Msg("a changed list of known malicious files cannot be used; the last good lists stay in use")
	event := core.NewSecurityEvent(ModuleName, "known_files_unread", core.SeverityLow, "a changed list cannot be used")
	event.ObservationOnly = true
	w.raiseAlert(event, core.SeverityLow, "List of Malicious Files Not Read",
		fmt.Sprintf("A list or rule file of known_bad_files changed, but it cannot be used: %s. The last good lists stay in use. 1-SEC reads the file again when it changes.", strings.TrimSuffix(reason, ".")), "known_files_unread")
}

// ask queues a file that a sensor of this engine saw. It never waits: detection
// goes on while files are read.
func (k *knownFiles) ask(event *core.SecurityEvent, path, open string) {
	k.askProgram(event, path, open, "")
}

func (k *knownFiles) askProgram(event *core.SecurityEvent, path, open, pid string) {
	if k == nil || path == "" || !k.useful() {
		return
	}
	select {
	case k.queue <- knownFileJob{event: event, path: path, open: open, pid: pid, own: true}:
	default:
		k.mu.Lock()
		k.status.NotAsked++
		k.mu.Unlock()
	}
}

// useful is false while there are only threat feeds and none of them holds a
// checksum. Then no file needs to be read.
func (k *knownFiles) useful() bool {
	if len(k.cfg.Lists)+len(k.cfg.YaraRules) > 0 || !k.cfg.AllSums {
		return true
	}
	feeds := core.CurrentFileFeeds()
	return feeds != nil && feeds.HasChecksums()
}

func (k *knownFiles) run(ctx context.Context) {
	defer close(k.done)
	look := time.NewTicker(listLookDelay)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-look.C:
			k.reread()
		case job := <-k.queue:
			k.check(ctx, job)
		}
	}
}

func (k *knownFiles) check(ctx context.Context, job knownFileJob) {
	if job.open != job.path {
		// The number may belong to another program by now.
		link, err := os.Readlink(job.open)
		if err != nil || cleanProcessText(link, maxProcessPathBytes) != job.path {
			job.open = job.path
		}
	}
	info, err := os.Stat(job.open)
	if err != nil {
		k.count(err)
		return
	}
	changed, number := lastChange(job.open, info)
	state := knownFileState{info.Size(), info.ModTime(), changed, number}
	// Keep the answer for harmless files only, so that every start of a known
	// bad one is reported.
	if last, found := k.seen.Get(job.path); found && last.knownFileState == state {
		k.askFeeds(job, knownbad.Result{SHA256: last.sums[0], Sums: last.sums, Info: info})
		return
	}
	result, err := k.lists().File(ctx, job.open)
	k.count(err)
	if len(result.Names) > 0 {
		k.mu.Lock()
		k.status.Found++
		k.mu.Unlock()
		k.report(job, result)
		return
	}
	if err == nil {
		k.seen.Add(job.path, harmlessFile{state, result.Sums})
	}
	k.askFeeds(job, result)
}

func (k *knownFiles) askFeeds(job knownFileJob, result knownbad.Result) {
	feeds := core.CurrentFileFeeds()
	if !k.cfg.AllSums || feeds == nil || len(result.Sums) == 0 {
		return
	}
	listed, found := feeds.ListedFile(result.Sums)
	if !found {
		return
	}
	k.mu.Lock()
	k.status.Found++
	k.mu.Unlock()
	job.feed, result.Names, result.Rules = &listed, []string{listed.Feed}, false
	k.report(job, result)
}

func (k *knownFiles) count(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case err == nil:
		k.status.Checked++
	case errors.Is(err, knownbad.ErrSkipped):
		k.status.Skipped++
	case errors.Is(err, os.ErrNotExist): // gone before it could be read
		k.status.Failed++
	default:
		k.status.Failed++
		k.status.Problem = core.PlainText(err.Error(), 300)
	}
}

func (k *knownFiles) snapshot() *KnownFileStatus {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.status
	return &s
}

// askAbout picks the file out of an event, or looks up a reported hash.
func (k *knownFiles) askAbout(event *core.SecurityEvent) {
	if k == nil {
		return
	}
	for _, key := range []string{"hash", "sha256", "new_hash"} {
		if name, found := k.lists().Hash(getStringDetail(event, key)); found {
			path := getStringDetail(event, "path")
			if path == "" {
				path = getStringDetail(event, "executable_path")
			}
			k.mu.Lock()
			k.status.Found++
			k.mu.Unlock()
			k.report(knownFileJob{event: event, path: path}, knownbad.Result{Names: []string{name}, SHA256: getStringDetail(event, key)})
			return
		}
	}
}

func (w *Watcher) reportKnownFile(job knownFileJob, result knownbad.Result) {
	limit := job.path
	if !job.own {
		limit = "reported " + limit // what others send cannot use up the alerts of our own sensors
	}
	if ok, _ := w.knownAlerts.take(time.Now(), limit, 1, 5); !ok {
		return // the same file again and again
	}
	names := core.PlainText(strings.Join(result.Names, ", "), 200)
	what := "is on a list of known malicious files"
	severity := core.SeverityCritical
	if result.Rules {
		what, severity = "matches a YARA rule for malicious files", core.SeverityHigh
	}
	title, more, ours := "Known Malicious File", "", ""
	if job.feed != nil {
		what, severity, title = "is on a threat feed", core.SeverityHigh, "File on a Threat Feed"
		more = fmt.Sprintf(" The list is dated %s. 1-SEC only tells you, because others wrote it.", job.feed.Dated.UTC().Format(time.DateOnly))
		if job.feed.Stale {
			severity, more = core.SeverityMedium, more+" It is older than your limit (stale_after_hours), so get a new one first."
		}
		if ours = comesWithSystem(job.path, result.Info); ours != "" {
			severity, more = core.SeverityInfo, more+" But "+ours+", and it is unchanged. So the list is probably wrong."
		}
	}
	event := *job.event
	event.Module, event.Severity = ModuleName, severity // also for a hash that another tool reported
	// The start of a program only observes, because its number can belong to
	// another program later. Here the file and the run are proven below.
	proven := job.own && result.Info != nil && job.feed == nil
	event.ObservationOnly = job.feed != nil || event.ObservationOnly && !proven
	alert := core.NewAlert(&event, title, fmt.Sprintf("%s %s: %s.%s", job.path, what, names, more))
	alert.Type = "known_malicious_file"
	alert.Metadata["path"], alert.Metadata["known_as"], alert.Metadata["sha256"] = job.path, names, result.SHA256
	for _, key := range []string{"process_name", "parent_process", "host_id", "process_uid"} {
		if v := getStringDetail(job.event, key); v != "" {
			alert.Metadata[key] = v
		}
	}
	runtimeResponseEvidence(alert, &event)
	if proven {
		file := core.KnownBadFile{Path: job.path, Info: result.Info, SHA256: result.SHA256, Keep: belongsToSystem(job.path)}
		alert.NameKnownBadFile(file)
		if run, same := runsFrom(job.pid, result.Info); same {
			alert.NameProcess(run, file.MayStop(!result.Rules))
		}
	}
	alert.Mitigations = getRuntimeMitigations(alert.Type)
	if ours != "" {
		alert.Mitigations = []string{"Tell the makers of the list", "If more files of the system are listed, look for another list"}
	}
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
}

// comesWithSystem names the package or maker of an unchanged file. A program in
// a container can have the path of a file here, so it must be the same file.
func comesWithSystem(path string, checked os.FileInfo) string {
	info, err := os.Stat(path)
	if err != nil || checked == nil || !os.SameFile(info, checked) {
		return ""
	}
	if origin := fileOrigins([]string{path})[path]; origin.intact {
		return keptOrigin(origin)
	}
	return ""
}

// belongsToSystem names the package or the maker of the system that a file came
// with. Such a file is replaced with the package manager, never moved away.
func belongsToSystem(path string) string {
	return keptOrigin(fileOrigins([]string{path})[path])
}

func keptOrigin(origin fileOrigin) string {
	switch {
	case strings.HasPrefix(origin.text, "package "), strings.HasPrefix(origin.text, "Homebrew package "):
		return "the file belongs to " + origin.text
	case origin.intact && (strings.HasPrefix(origin.text, "signed by Microsoft ") || strings.HasPrefix(origin.text, "signed by Apple") || origin.text == "signed by Software Signing"):
		return "the file is part of the system: it is " + origin.text
	}
	return ""
}

// runsFrom finds the program with this number and proves that it runs from the
// file that was checked. The number can belong to another program by now.
func runsFrom(pid string, checked os.FileInfo) (core.ProcessRun, bool) {
	n, err := strconv.ParseUint(pid, 10, 31)
	if err != nil {
		return core.ProcessRun{}, false
	}
	run, err := core.FindProcess(uint32(n))
	if err != nil {
		return run, false
	}
	file := run.Path
	if goruntime.GOOS == "linux" {
		file = "/proc/" + pid + "/exe"
	}
	info, err := os.Stat(file)
	if err != nil || !os.SameFile(info, checked) {
		return run, false
	}
	again, err := core.FindProcess(uint32(n))
	return run, err == nil && again == run
}
