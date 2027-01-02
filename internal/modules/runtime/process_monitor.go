package runtime

// Process sensor, on by default on Linux and opt-in elsewhere. It polls the operating system process table in-process
// and read-only: no helper program, driver or elevated rights. A process that
// starts and ends between two polls is not inspected. With Linux kernel
// notifications the program is read the moment it starts, also when a process
// replaces its own program. Without them, that second program is not reported.
// On Windows the records of the Security log do the same, if Windows writes them.

import (
	"context"
	"errors"
	"fmt"
	"os"
	goruntime "runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
)

const (
	processMonitorSource       = "process_poll"
	defaultProcessPollSeconds  = 2
	defaultProcessEventsMinute = 600
	maxProcessEventsMinute     = 6000
	maxTrackedProcesses        = 32768
	maxCommandLineBytes        = 32 << 10
	maxProcessNameBytes        = 256
	maxProcessPathBytes        = 4096
)

// processEntry identifies a process by PID and start time. A zero start time
// means the operating system did not let this account read it.
type processEntry struct {
	pid, ppid uint32
	started   time.Time
	name      string
}

type processSnapshot struct {
	entries   []processEntry
	truncated bool // more processes exist than the table may hold
	hidden    bool // the system hides other accounts' processes
}

type processDetail struct {
	path        string
	commandLine string
	cut         bool // command line was longer than the limit
	uid         string
	user        string // only from a record of Windows
	place       processPlace
}

// processPlace says where on a Linux host a program runs.
type processPlace struct {
	container string // identity of the container, empty on the host itself
	added     bool   // the program is not part of the container's image
	folder    string // working folder, only when it is shared memory
	terminal  bool   // a container's program that a terminal belongs to
	network   bool   // input and output are a network connection
	piped     bool   // input comes from another program
}

// processSource is the per-platform reader. detail returns nothing when the PID
// no longer belongs to the given entry.
type processSource interface {
	snapshot(limit int) (processSnapshot, error)
	detail(processEntry) processDetail
}

// ProcessMonitorStatus describes what the process sensor can see, not whether
// the computer is clean.
type ProcessMonitorStatus struct {
	Kernel             *KernelProcessStatus `json:"kernel_events,omitempty"`
	Files              *SensitiveFileStatus `json:"sensitive_files,omitempty"`
	Calls              *KernelCallStatus    `json:"kernel_calls,omitempty"`
	Hidden             *HiddenProgramStatus `json:"hidden_programs,omitempty"`
	State              string               `json:"state"` // not_configured, starting, observed, degraded or stopped
	Reason             string               `json:"reason,omitempty"`
	IntervalSeconds    int                  `json:"interval_seconds,omitempty"`
	Baseline           int                  `json:"baseline"` // already running at start; not reported as events
	Tracked            int                  `json:"tracked"`
	Unreadable         int                  `json:"unreadable"` // in the latest poll
	Observed           uint64               `json:"observed_starts"`
	Dropped            uint64               `json:"dropped_starts"`
	ShortPrograms      bool                 `json:"short_programs"` // also programs that end between two polls are seen
	CommandLineUnknown uint64               `json:"command_line_unknown"`
	FailedPolls        uint64               `json:"failed_polls"`
	LastPoll           *time.Time           `json:"last_poll,omitempty"`
	Limit              string               `json:"limit,omitempty"`
}

type processSensor struct {
	source     processSource
	interval   time.Duration
	perMin     int
	host       string
	now        func() time.Time
	dropNotice time.Time
	emit       func(local, shared *core.SecurityEvent)
	degraded   func(reason string)
	done       chan struct{}
	wake       chan struct{}
	caught     chan caughtStart // nil without kernel notifications
	files      *fileGuard
	filesDone  chan struct{}
	callsDone  chan struct{}
	hiddenDone chan struct{}
	attached   func(tracer, target program)
	hooks      func() // looks at the settings that start programs; nil outside Linux

	// Owned by the polling goroutine after start.
	known       map[uint32]processEntry
	windowStart time.Time
	windowUsed  int
	pipes       pipelines
	accounts    allowance
	missed      bool                    // some starts were not checked since the last poll
	waiting     map[uint32]processEntry // found by a poll, but over the limit
	polled      *polledStarts           // reported by a poll, so that its record is not reported too
	unread      map[uint32]processEntry // the last poll found it, but could not read it
	reported    map[string]bool

	tooMany atomic.Int64 // starts that found the queue for the checks full

	mu     sync.Mutex
	status ProcessMonitorStatus
}

type processSettings struct {
	kernel   bool
	files    bool
	calls    bool
	chosen   bool // the settings ask for the sensor, so failing to start is an error
	enabled  bool
	interval time.Duration
	perMin   int
}

// ValidateProcessSettings checks configuration without opening any sensor.
func ValidateProcessSettings(settings map[string]any) error {
	_, err := parseProcessSettings(settings)
	return err
}

// Without a setting, a Linux host watches its programs and sensitive files.
var processMonitorDefault = goruntime.GOOS == "linux"

func parseProcessSettings(settings map[string]interface{}) (processSettings, error) {
	out := processSettings{interval: defaultProcessPollSeconds * time.Second, perMin: defaultProcessEventsMinute, enabled: processMonitorDefault}
	if raw := settings["process_monitor"]; raw != nil {
		enabled, ok := raw.(bool)
		if !ok {
			return out, errors.New("process_monitor must be true or false")
		}
		out.enabled, out.chosen = enabled, enabled
	}
	for _, field := range []struct {
		key string
		to  *bool
	}{{"kernel_process_events", &out.kernel}, {"sensitive_file_watch", &out.files}, {"kernel_call_watch", &out.calls}} {
		*field.to = out.enabled && (processMonitorDefault || field.to == &out.kernel && core.FollowStartRecords != nil)
		if field.to == &out.calls { // it names programs in the same way
			*field.to = *field.to && out.files
		}
		raw, set := settings[field.key]
		if !set {
			continue
		}
		v, ok := raw.(bool)
		if !ok {
			return out, fmt.Errorf("%s must be true or false", field.key)
		}
		if v && !out.enabled {
			return out, fmt.Errorf("%s requires process_monitor", field.key)
		}
		if v && field.to == &out.calls && !out.files {
			return out, errors.New("kernel_call_watch requires sensitive_file_watch")
		}
		*field.to = v
	}
	if !out.enabled {
		return out, nil
	}
	if out.kernel { // every short command counts now
		out.perMin = maxProcessEventsMinute
	}
	for _, field := range []struct {
		key string
		max int
		set func(int)
	}{
		{"process_poll_seconds", 60, func(n int) { out.interval = time.Duration(n) * time.Second }},
		{"process_max_events_per_minute", maxProcessEventsMinute, func(n int) { out.perMin = n }},
	} {
		raw, set := settings[field.key]
		if !set {
			continue
		}
		n, ok := raw.(int)
		if f, isFloat := raw.(float64); isFloat && f == float64(int(f)) {
			n, ok = int(f), true
		}
		if !ok || n < 1 || n > field.max {
			return out, fmt.Errorf("%s must be a whole number from 1 to %d", field.key, field.max)
		}
		field.set(n)
	}
	return out, nil
}

// startProcessSensor takes the baseline before returning, so a sensor that
// cannot read the process table fails module start instead of staying silent.
func (w *Watcher) startProcessSensor(settings map[string]interface{}) error {
	w.processes = nil
	cfg, err := parseProcessSettings(settings)
	if err != nil || !cfg.enabled {
		return err
	}
	source, err := newProcessSource()
	if err != nil {
		return w.sensorMissing(cfg, fmt.Errorf("process_monitor: %w", err))
	}
	host, _ := os.Hostname()
	s := newProcessSensor(source, cfg, host)
	s.emit = func(local, shared *core.SecurityEvent) {
		// The router never returns a module's own event to it, so check locally.
		_ = w.HandleEvent(local)
		w.pipeline.CheckLocal(local)
		if path := getStringDetail(local, "executable_path"); path != "" {
			open := path
			if goruntime.GOOS == "linux" { // also reaches into containers
				open = "/proc/" + getStringDetail(local, "process_id") + "/exe"
			}
			w.known.askProgram(local, path, open, getStringDetail(local, "process_id"))
		}
		if w.bus != nil {
			if err := w.bus.PublishEvent(shared); err != nil {
				w.logger.Warn().Err(err).Msg("could not share a process start event")
			}
		}
	}
	s.degraded = w.reportProcessCoverage
	if err := s.baseline(); err != nil {
		return w.sensorMissing(cfg, fmt.Errorf("process_monitor cannot read the process table: %w", err))
	}
	s.attached = w.reportAttach
	if goruntime.GOOS == "linux" {
		s.hooks = func() { w.checkHostHooks(s.host) }
		s.hooks()
	}
	if cfg.files {
		s.filesDone = make(chan struct{})
		w.startFileGuard(w.ctx, s)
	}
	if cfg.calls && s.files != nil {
		s.status.Calls = &KernelCallStatus{State: "starting"}
		s.callsDone = make(chan struct{})
		w.startCallGuard(w.ctx, s)
		s.status.Hidden = &HiddenProgramStatus{State: "starting"}
		s.hiddenDone = make(chan struct{})
		go func() {
			defer close(s.hiddenDone)
			w.watchHidden(w.ctx, s, func(change func(*HiddenProgramStatus)) {
				s.mu.Lock()
				defer s.mu.Unlock()
				change(s.status.Hidden)
			})
		}()
	}
	if cfg.kernel {
		s.status.Kernel = &KernelProcessStatus{State: "starting"}
		s.wake = make(chan struct{}, 1)
		s.caught = make(chan caughtStart, 1024)
		if core.FollowStartRecords != nil {
			s.polled = newPolledStarts()
		}
	}
	w.processes = s
	go s.run(w.ctx)
	return nil
}

// sensorMissing fails the start only when the settings ask for the sensor.
func (w *Watcher) sensorMissing(cfg processSettings, err error) error {
	if cfg.chosen {
		return err
	}
	w.logger.Warn().Err(err).Msg("new programs are not checked on this host")
	return nil
}

func newProcessSensor(source processSource, cfg processSettings, host string) *processSensor {
	return &processSensor{
		source: source, interval: cfg.interval, perMin: cfg.perMin, host: host,
		now: time.Now, done: make(chan struct{}), reported: map[string]bool{},
		emit: func(_, _ *core.SecurityEvent) {}, degraded: func(string) {}, attached: func(_, _ program) {},
		status: ProcessMonitorStatus{
			State: "starting", IntervalSeconds: int(cfg.interval / time.Second),
			Limit: fmt.Sprintf("Processes that live shorter than the %s poll interval can be missed.", cfg.interval),
		},
	}
}

func (s *processSensor) baseline() error {
	snap, err := s.source.snapshot(maxTrackedProcesses)
	if err != nil {
		return err
	}
	_, unreadable := s.replaceTable(snap)
	s.mu.Lock()
	s.status.Baseline = len(s.known)
	s.mu.Unlock()
	s.finishPoll(snap, unreadable, 0)
	return nil
}

func (s *processSensor) run(ctx context.Context) {
	defer close(s.done)
	if s.wake != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if core.FollowStartRecords != nil {
				s.watchRecords(ctx)
			} else {
				s.watchKernel(ctx, openKernelFeed)
			}
		}()
		defer func() { <-done }()
	}
	s.pollLoop(ctx)
}

func (s *processSensor) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.poll(ctx)
			if s.hooks != nil {
				s.hooks()
			}
		case c := <-s.caught:
			if c.target != nil {
				s.attached(program{entry: c.entry, detail: c.detail, parent: c.parent.name}, *c.target)
			} else {
				s.inspect(c)
			}
		case <-s.wake:
			if ctx.Err() != nil {
				return
			}
			s.mu.Lock()
			s.status.Kernel.ExtraPolls++
			s.mu.Unlock()
			s.poll(ctx)
		}
	}
}

// take returns how many of n starts may still be checked this minute.
func (s *processSensor) take(n int) int {
	now := s.now()
	if now.Sub(s.windowStart) >= time.Minute || now.Before(s.windowStart) {
		s.windowStart, s.windowUsed = now, 0
	}
	n = min(n, s.perMin-s.windowUsed)
	s.windowUsed += n
	return n
}

// inspect checks a program that was read the moment it started, and remembers
// it so that the next look at the table does not report it again.
func (s *processSensor) inspect(c caughtStart) {
	if c.recorded && s.sawStart(c.entry) {
		return
	}
	s.known[c.entry.pid] = c.entry
	before := map[uint32]processEntry{}
	if c.parent.pid != 0 {
		before[c.parent.pid] = c.parent
	}
	limit := s.perMin
	if c.detail.uid != "" && c.detail.uid != "0" {
		limit = (limit + 1) / 2 // one account must not use up what the others need
	}
	cost := 1 + len(c.detail.commandLine)/2048 // a long command line takes longer to check
	if ok, _ := s.accounts.take(s.now(), c.detail.uid, cost, limit); !ok || s.take(1) == 0 {
		delete(s.known, c.entry.pid) // the next poll tries again if it still runs
		s.missed = true
		s.mu.Lock()
		s.status.Dropped++
		s.mu.Unlock()
		return
	}
	local, shared := s.events(c.entry, c.detail, before, 0)
	s.mu.Lock()
	s.status.Observed++
	s.status.Kernel.Inspected++
	s.mu.Unlock()
	s.emit(local, shared)
}

// poll reads the table once and reports processes that were not there before.
func (s *processSensor) poll(ctx context.Context) {
	defer func() {
		if recover() != nil {
			s.failPoll("internal_error")
		}
	}()
	snap, err := s.source.snapshot(maxTrackedProcesses)
	if err != nil {
		s.failPoll("process_table_unreadable") // the old table stays, so the next poll still finds survivors
		return
	}
	before := s.known
	fresh, unreadable := s.replaceTable(snap)

	// Programs that waited for their turn go last, so they cannot keep out new ones.
	slices.SortStableFunc(fresh, func(a, b processEntry) int {
		_, first := s.waiting[a.pid]
		_, second := s.waiting[b.pid]
		switch {
		case first == second:
			return 0
		case first:
			return 1
		}
		return -1
	})
	allowed := s.take(len(fresh))
	dropped := int(s.tooMany.Swap(0))
	waiting := map[uint32]processEntry{}
	for _, entry := range fresh[allowed:] {
		if old, seen := s.waiting[entry.pid]; !seen || !sameProcess(old, entry) {
			dropped++
		}
		waiting[entry.pid] = entry
		delete(s.known, entry.pid) // so that the next poll finds it again
	}
	s.waiting = waiting
	unread := map[uint32]processEntry{}
	for _, entry := range fresh[:allowed] {
		if ctx.Err() != nil {
			return
		}
		detail := s.source.detail(entry)
		// It probably just ended, and its record will tell more. If it still runs
		// and no record came, the next poll tells it.
		if old, again := s.unread[entry.pid]; detail.path == "" && detail.commandLine == "" && s.recordsComing() && !(again && sameProcess(old, entry)) {
			unread[entry.pid] = entry
			delete(s.known, entry.pid)
			continue
		}
		local, shared := s.events(entry, detail, before, dropped)
		s.mu.Lock()
		s.status.Observed++
		if detail.commandLine == "" {
			s.status.CommandLineUnknown++
		}
		s.mu.Unlock()
		if s.polled != nil {
			s.polled.Add(entry.pid, entry)
		}
		s.emit(local, shared)
	}
	s.unread = unread
	s.finishPoll(snap, unreadable, dropped)
}

// replaceTable installs the new table and returns the processes that were not
// in the old one, plus how many could not be identified.
func (s *processSensor) replaceTable(snap processSnapshot) (fresh []processEntry, unreadable int) {
	next := make(map[uint32]processEntry, len(snap.entries))
	for _, entry := range snap.entries {
		if entry.started.IsZero() || entry.name == "" {
			unreadable++
		}
		old, seen := s.known[entry.pid]
		if seen && sameProcess(old, entry) {
			if entry.started.IsZero() {
				entry.started = old.started
			}
			if entry.name == "" {
				entry.name = old.name
			}
		} else if entry.name != "" {
			fresh = append(fresh, entry)
		}
		next[entry.pid] = entry
	}
	s.known = next
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].pid < fresh[j].pid })
	return fresh, unreadable
}

// sameProcess falls back to name and parent only when a start time is missing.
func sameProcess(old, entry processEntry) bool {
	if !old.started.IsZero() && !entry.started.IsZero() {
		return old.started.Equal(entry.started)
	}
	return old.name == "" || entry.name == "" || (old.name == entry.name && old.ppid == entry.ppid)
}

// events builds the event for local checks, which holds the full command line,
// and the copy for the event bus, which never does because the bus is stored.
func (s *processSensor) events(entry processEntry, detail processDetail, before map[uint32]processEntry, dropped int) (local, shared *core.SecurityEvent) {
	name := cleanProcessText(entry.name, maxProcessNameBytes)
	event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "Process started: "+name)
	event.Source = processMonitorSource
	// A polled PID may already belong to something else when a response would run.
	event.ObservationOnly = true
	set := func(key, value string) {
		if value != "" {
			event.Details[key] = value
		}
	}
	event.Details["monitor_source"] = processMonitorSource
	event.Details["dropped_events"] = dropped
	set("process_name", name)
	set("process_id", strconv.FormatUint(uint64(entry.pid), 10))
	set("host_id", s.host)
	set("executable_path", cleanProcessText(detail.path, maxProcessPathBytes))
	set("process_uid", detail.uid)
	set("user", cleanProcessText(detail.user, maxProcessNameBytes))
	set("container_mount_id", detail.place.container)
	set("working_folder", cleanProcessText(detail.place.folder, maxProcessPathBytes))
	if detail.place.added {
		event.Details["not_in_container_image"] = true
	}
	if detail.place.network {
		event.Details["network_streams"] = true
	}
	if detail.place.terminal {
		event.Details["terminal"] = true
	}
	if !entry.started.IsZero() {
		set("process_start_time", entry.started.UTC().Format(time.RFC3339Nano))
	}
	parent, found := s.known[entry.ppid]
	if !found {
		parent, found = before[entry.ppid] // ended since the last poll
	}
	// A parent PID that started after its child was reused by another process.
	if found && entry.ppid != 0 && !(!entry.started.IsZero() && parent.started.After(entry.started)) {
		set("parent_process", cleanProcessText(parent.name, maxProcessNameBytes))
		set("parent_process_id", strconv.FormatUint(uint64(entry.ppid), 10))
		if !parent.started.IsZero() {
			set("parent_process_start_time", parent.started.UTC().Format(time.RFC3339Nano))
		}
	}
	set("ancestors", ancestors(entry, func(pid uint32) (processEntry, bool) {
		if e, ok := s.known[pid]; ok {
			return e, true
		}
		e, ok := before[pid]
		return e, ok
	}))
	if detail.cut {
		event.Details["command_line_truncated"] = true
	}
	copied := *event
	copied.Details = make(map[string]interface{}, len(event.Details))
	for key, value := range event.Details {
		copied.Details[key] = value
	}
	if matched := ransomware.MatchedCommand(detail.commandLine); matched != "" {
		copied.Details["matched_command"] = matched
	}
	set("command_line", detail.commandLine)
	set("pipeline", s.pipes.add(entry, detail)) // only for the local check, like the line above
	// npm starts project scripts through a shell, which otherwise looks like a
	// web server that was broken into. Only the local check sees this line.
	if found && nodeShell(name, parent.name) {
		set("parent_command_line", s.source.detail(parent).commandLine)
	}
	return event, &copied
}

const maxAncestors = 5

// ancestors names the programs above this one, the nearest first. It has names
// and numbers only, because command lines can hold secrets.
func ancestors(entry processEntry, look func(pid uint32) (processEntry, bool)) string {
	var line []string
	for range maxAncestors {
		parent, found := look(entry.ppid)
		// A parent that is younger than its child has taken over an old number.
		if !found || entry.ppid == 0 || entry.ppid == entry.pid || !entry.started.IsZero() && parent.started.After(entry.started) {
			break
		}
		line = append(line, fmt.Sprintf("%s (%d)", cleanProcessText(parent.name, maxProcessNameBytes), parent.pid))
		entry = parent
	}
	return strings.Join(line, " < ")
}

func (s *processSensor) failPoll(reason string) {
	s.mu.Lock()
	if s.status.State == "stopped" {
		s.mu.Unlock()
		return
	}
	s.status.FailedPolls++
	s.status.State, s.status.Reason = "degraded", reason
	s.mu.Unlock()
	s.reportOnce(reason)
}

func (s *processSensor) finishPoll(snap processSnapshot, unreadable, dropped int) {
	at := s.now().UTC()
	missed := s.missed
	s.missed = false
	s.mu.Lock()
	if s.status.State == "stopped" {
		s.mu.Unlock()
		return
	}
	s.status.LastPoll = &at
	s.status.Tracked, s.status.Unreadable = len(s.known), unreadable
	// #nosec G115 -- a count is never negative.
	s.status.Dropped += uint64(dropped)
	reason := ""
	switch {
	case snap.truncated:
		reason = "process_table_full"
	case s.status.Dropped > 0: // sticky: lost starts are not recovered later
		reason = "process_starts_dropped"
	case snap.hidden:
		reason = "other_accounts_hidden"
	case unreadable > 0:
		reason = "some_processes_unreadable"
	}
	s.status.State, s.status.Reason = "observed", reason
	if reason != "" {
		s.status.State = "degraded"
	}
	s.mu.Unlock()
	switch {
	case (dropped > 0 || missed) && (s.dropNotice.IsZero() || at.Sub(s.dropNotice) >= time.Hour || at.Before(s.dropNotice)):
		s.dropNotice = at
		s.degraded("process_starts_dropped")
	case reason != "" && reason != "process_starts_dropped":
		s.reportOnce(reason)
	}
}

func (s *processSensor) reportOnce(reason string) {
	if !s.reported[reason] {
		s.reported[reason] = true
		s.degraded(reason)
	}
}

// ProcessMonitorStatus returns cached coverage only; it does not read processes.
func (w *Watcher) ProcessMonitorStatus() ProcessMonitorStatus {
	s := w.processes
	if s == nil {
		return ProcessMonitorStatus{State: "not_configured"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.status
	if status.Kernel != nil {
		snapshot := *status.Kernel
		status.Kernel = &snapshot
		status.ShortPrograms = snapshot.State == "observed" || snapshot.State == "degraded"
		// Windows writes no records until somebody asks for them, so that is no fault.
		if status.State == "observed" && (snapshot.State == "unavailable" || snapshot.State == "degraded") && snapshot.Reason != core.StartRecordsOff {
			status.State, status.Reason = "degraded", "kernel_events_incomplete"
		}
	}
	if s.files != nil {
		status.Files = s.files.snapshot()
	}
	if status.Calls != nil {
		snapshot := *status.Calls
		status.Calls = &snapshot
	}
	if status.Hidden != nil {
		snapshot := *status.Hidden
		status.Hidden = &snapshot
	}
	return status
}

func (w *Watcher) stopProcessSensor() {
	s := w.processes
	if s == nil {
		return
	}
	s.mu.Lock()
	s.status.State, s.status.Reason = "stopped", ""
	s.mu.Unlock()
	<-s.done
	if s.files != nil {
		<-s.filesDone
		s.files.set("stopped", 0)
	}
	if s.callsDone != nil {
		<-s.callsDone
		<-s.hiddenDone
	}
	s.mu.Lock()
	if s.status.Hidden != nil {
		s.status.Hidden.State = "stopped"
	}
	if s.status.Calls != nil {
		s.status.Calls.State = "stopped"
	}
	if s.status.Kernel != nil {
		s.status.Kernel.State = "stopped"
	}
	s.mu.Unlock()
}

var processCoverageText = map[string]string{
	"process_table_unreadable":  "The process table could not be read. New processes may be missed until reading works again.",
	"internal_error":            "One reading of the process table failed. New processes may have been missed.",
	"process_table_full":        "More processes are running than the sensor can track. Some new processes may be missed.",
	"process_starts_dropped":    "Too many processes started within a minute. Some were counted but not checked.",
	"other_accounts_hidden":     "This system hides processes of other accounts. Only visible processes are checked.",
	"some_processes_unreadable": "Some processes cannot be fully read by this account, so their identity is not confirmed.",
}

func (w *Watcher) reportProcessCoverage(reason string) {
	w.logger.Warn().Str("reason", reason).Msg("process monitoring coverage incomplete")
	if w.pipeline == nil {
		return
	}
	text := processCoverageText[reason]
	if reason == "process_starts_dropped" {
		text = fmt.Sprintf("%s Total since start: %d.", text, w.ProcessMonitorStatus().Dropped)
	}
	severity := core.SeverityMedium
	if reason == "some_processes_unreadable" || reason == "other_accounts_hidden" {
		severity = core.SeverityInfo // normal without administrator rights
	}
	event := core.NewSecurityEvent(ModuleName, "process_monitor_coverage", severity, text)
	event.ObservationOnly = true
	alert := core.NewAlert(event, "Process monitoring incomplete", text)
	alert.Metadata["monitor_source"] = processMonitorSource
	alert.Metadata["coverage_state"] = "degraded"
	alert.Metadata["coverage_reason"] = reason
	w.pipeline.Process(alert)
}

// cleanProcessText bounds text that the observed process chose for itself.
func cleanProcessText(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?")))
}

var errProcessMonitorUnsupported = errors.New("unsupported on " + goruntime.GOOS)
