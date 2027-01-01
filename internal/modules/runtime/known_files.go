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

const knownFileQueue = 512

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
}

type knownFiles struct {
	checker *knownbad.Checker
	queue   chan knownFileJob
	done    chan struct{}
	seen    *lru.Cache[string, knownFileState]
	report  func(knownFileJob, knownbad.Result)

	mu     sync.Mutex
	status KnownFileStatus
}

type knownFileJob struct {
	event *core.SecurityEvent
	path  string // as people know it
	open  string // where it can be read now
	pid   string // of a program that this engine saw start from it
	own   bool   // a sensor of this engine named the file, not another tool
}

type knownFileState struct {
	size    int64
	written time.Time
	changed int64 // by anybody in any way; a program cannot easily set this time back
	number  uint64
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

func (w *Watcher) startKnownFiles(settings map[string]interface{}) error {
	w.known = nil // a restart may have other settings
	cfg, err := parseKnownFiles(settings)
	if err != nil || cfg == nil {
		return err
	}
	checker, err := knownbad.Open(*cfg)
	if err != nil {
		return fmt.Errorf("known_bad_files: %w", err)
	}
	k := &knownFiles{checker: checker, queue: make(chan knownFileJob, knownFileQueue), done: make(chan struct{}), report: w.reportKnownFile}
	k.status.Entries, k.status.Ignored = checker.Entries, checker.Ignored
	k.seen, _ = lru.New[string, knownFileState](20000)
	w.known = k
	go k.run(w.ctx)
	return nil
}

// ask queues a file that a sensor of this engine saw. It never waits: detection
// goes on while files are read.
func (k *knownFiles) ask(event *core.SecurityEvent, path, open string) {
	k.askProgram(event, path, open, "")
}

func (k *knownFiles) askProgram(event *core.SecurityEvent, path, open, pid string) {
	if k == nil || path == "" {
		return
	}
	select {
	case k.queue <- knownFileJob{event, path, open, pid, true}:
	default:
		k.mu.Lock()
		k.status.NotAsked++
		k.mu.Unlock()
	}
}

func (k *knownFiles) run(ctx context.Context) {
	defer close(k.done)
	for {
		select {
		case <-ctx.Done():
			return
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
	if last, found := k.seen.Get(job.path); found && last == state {
		return
	}
	result, err := k.checker.File(ctx, job.open)
	k.count(err)
	if len(result.Names) > 0 {
		k.mu.Lock()
		k.status.Found++
		k.mu.Unlock()
		k.report(job, result)
	} else if err == nil {
		k.seen.Add(job.path, state)
	}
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
		if name, found := k.checker.Hash(getStringDetail(event, key)); found {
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
	event := *job.event
	event.Module, event.Severity = ModuleName, severity // also for a hash that another tool reported
	alert := core.NewAlert(&event, "Known Malicious File", fmt.Sprintf("%s %s: %s.", job.path, what, names))
	alert.Type = "known_malicious_file"
	alert.Metadata["path"], alert.Metadata["known_as"], alert.Metadata["sha256"] = job.path, names, result.SHA256
	for _, key := range []string{"process_name", "parent_process", "host_id", "process_uid"} {
		if v := getStringDetail(job.event, key); v != "" {
			alert.Metadata[key] = v
		}
	}
	runtimeResponseEvidence(alert, &event)
	if job.own && result.Info != nil {
		file := core.KnownBadFile{Path: job.path, Info: result.Info, SHA256: result.SHA256, Keep: belongsToSystem(job.path)}
		alert.NameKnownBadFile(file)
		if run, same := runsFrom(job.pid, result.Info); same {
			alert.NameProcess(run, file.MayStop(!result.Rules))
		}
	}
	alert.Mitigations = getRuntimeMitigations(alert.Type)
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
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
