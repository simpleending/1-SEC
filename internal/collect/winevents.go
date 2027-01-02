package collect

// windows_events reads the event logs of Windows itself: no other tool is
// needed. This file follows the logs and keeps the place in each of them.
// winevents_records.go turns the records into events.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	securityLog    = "Security"
	systemLog      = "System"
	powershellLog  = "Microsoft-Windows-PowerShell/Operational"
	pwshLog        = "PowerShellCore/Operational"
	taskLog        = "Microsoft-Windows-TaskScheduler/Operational"
	defenderLog    = "Microsoft-Windows-Windows Defender/Operational"
	applicationLog = "Application"
	rdpLog         = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
	sysmonLog      = "Microsoft-Windows-Sysmon/Operational"
)

// windowsSources says which records a group needs. Logs are read in this order,
// so a program start comes before what the program did.
var windowsSources = []struct {
	group, log string
	ids        []int // none means every record
}{
	{"signins", securityLog, []int{4624, 4625}},
	{"processes", securityLog, []int{4688}},
	{"services", securityLog, []int{4697}},
	{"tasks", securityLog, []int{4698, 4702}},
	{"logs", securityLog, []int{1102, 4719}},
	// 4624 tells from which address a session comes that other records only number.
	{"accounts", securityLog, []int{4624, 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4738, 4740, 4756, 4767}},
	{"kerberos", securityLog, []int{4768, 4769, 4771, 4776}},
	{"directory", securityLog, []int{4624, 4662}},
	{"shares", securityLog, []int{5145}},
	{"sysmon", sysmonLog, nil},
	{"powershell", powershellLog, []int{4104}},
	{"powershell", pwshLog, []int{4104}},
	{"services", systemLog, []int{7045}},
	{"logs", systemLog, []int{104}},
	{"tasks", taskLog, []int{106, 140}},
	{"sysmon", systemLog, []int{13, 109, 1074, 6006}}, // Windows shuts down, and Sysmon with it
	{"defender", defenderLog, []int{1015, 1116, 1117, 1118, 1119, 1121, 1123, 1126, 5001, 5007, 5010, 5012, 5013}},
	{"remote_desktop", rdpLog, []int{21, 25}},
	{"sqlserver", applicationLog, []int{18453, 18454, 18456, 18470, 18486}},
}

const (
	// Records written while the engine was stopped are read up to this number,
	// counted back from the newest one. The rest is counted as skipped.
	maxWindowsBacklog = 200_000
	// Records taken from one log before the next log has its turn.
	windowsTurn         = 512
	windowsRetry        = 30 * time.Second
	windowsPublishPause = 2 * time.Second
	windowsSaveEvery    = time.Second
	longestWait         = threatWait + 5*time.Second // the longest that a record waits for another one
	windowsMarkEvery    = 10 * time.Second
)

// Where reading starts. A positive number is the last record already read.
const (
	fromNewest = int64(-1)
	fromOldest = int64(0)
)

// windowsLog is one open log. read hands over waiting records, at most limit,
// and reports whether more may wait. A record that cannot be read comes as "".
type windowsLog interface {
	read(limit int, each func(record string) bool) (more bool, err error)
	close()
}

type windowsLogInfo struct {
	enabled        bool
	oldest, newest int64 // 0 in an empty log
}

type windowsLogs interface {
	open(log, query string, from int64) (windowsLog, error)
	info(log string) (windowsLogInfo, error)
	// wait returns when a record may wait, or after a moment.
	wait(ctx context.Context, logs []windowsLog)
	// unaudited names the groups whose records Windows does not write, because
	// auditing is off. It fails without administrator rights.
	unaudited(groups []string) ([]string, error)
}

var errWindowsEventsOnly = errors.New("windows_events reads the event logs of Windows and works only there")

var errNoSuchLog = fmt.Errorf("this log does not exist here: %w", fs.ErrNotExist)

// WindowsLogStatus shows what is known about one log.
type WindowsLogStatus struct {
	Log    string   `json:"log"`
	Groups []string `json:"groups"`
	State  string   `json:"state"` // reading, turned_off, not_installed, no_rights, failed or waiting
	Detail string   `json:"detail,omitempty"`
	// Records were read, Events were passed on. Most records need no check.
	Records    uint64     `json:"records"`
	Events     uint64     `json:"events"`
	LastRecord *time.Time `json:"last_record,omitempty"`
	Gaps       uint64     `json:"gaps"`                  // times that records were missing
	Missing    uint64     `json:"missing_records"`       // erased or overwritten before they were read; the log counts all kinds
	Skipped    uint64     `json:"skipped_old,omitempty"` // more waited after a stop than are read
	Unreadable uint64     `json:"unreadable,omitempty"`  // too large or damaged
	Repeated   uint64     `json:"repeated,omitempty"`    // the same service, task or file again
	Over       uint64     `json:"over_limit,omitempty"`  // more than is checked in a minute
	Cut        uint64     `json:"cut_scripts,omitempty"` // scripts that were checked only in part
	Scripts    uint64     `json:"scripts,omitempty"`     // PowerShell scripts that were checked
	LastGap    string     `json:"last_gap,omitempty"`
}

// WindowsEventsStatus is the state of the windows_events source.
type WindowsEventsStatus struct {
	Logs []WindowsLogStatus `json:"logs"`
	// NotAudited names groups whose records Windows does not write now.
	NotAudited    []string `json:"not_audited"`
	AuditingKnown bool     `json:"auditing_known"`
}

type followedLog struct {
	name     string
	groups   []string
	query    string
	open     windowsLog
	position int64 // everything up to this record is done; fromNewest before the first
	saved    int64
	// Some records wait for another one before they are told. The saved place is
	// behind them, so that a crash makes records come again and loses none.
	told   int64 // everything up to here was told
	next   int64 // and this far once longestWait is over
	nextAt time.Time
	last   int64 // number of the last record handed over
	// The log also holds records that nobody asked for. When all waiting records
	// were read, the newest number of a moment ago is done too. Without that,
	// every old log would look like one with missing records.
	mark    int64
	marked  time.Time
	since   int64 // records handed over after the mark
	drained bool
	behind  bool // more waited than one turn took
	emptied bool // it was cleared, and nothing came after that
	wasRead bool // since the start of the engine
	retry   time.Time
	warned  string
	status  WindowsLogStatus
}

// WindowsEventsCollector follows the chosen groups.
type WindowsEventsCollector struct {
	tag, stateFile string
	groups         []string
	logs           windowsLogs // tests replace it
	publish        func(*core.SecurityEvent) bool
	now            func() time.Time
	signInsKnown   bool // another source reads the sign-ins
	decoys         core.DecoyAccounts

	followed []*followedLog
	parser   *windowsParser
	witness  *sourceWitness

	mu      sync.Mutex // guards the statuses
	audited bool
	silent  []string
	stop    func()

	folderReady bool
}

func NewWindowsEventsCollector(groups []string, tag string) *WindowsEventsCollector {
	if tag == "" {
		tag = "windows"
	}
	c := &WindowsEventsCollector{tag: tag, groups: groups, logs: systemWindowsLogs(), now: time.Now}
	for _, source := range windowsSources {
		if !slices.Contains(groups, source.group) {
			continue
		}
		at := slices.IndexFunc(c.followed, func(f *followedLog) bool { return f.name == source.log })
		if at < 0 {
			at = len(c.followed)
			c.followed = append(c.followed, &followedLog{name: source.log, position: fromNewest, saved: fromNewest, told: fromNewest})
		}
		c.followed[at].groups = append(c.followed[at].groups, source.group)
	}
	for _, f := range c.followed {
		f.query = windowsQuery(f.name, groups)
		f.status = WindowsLogStatus{Log: f.name, Groups: f.groups, State: "waiting"}
	}
	return c
}

func (c *WindowsEventsCollector) Name() string {
	return "windows_events:" + strings.Join(c.groups, ",")
}

func (c *WindowsEventsCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("windows-events-%x.json", hash[:8]))
	}
}

// windowsQuery asks a log only for the records that the groups need. Windows
// allows about twenty conditions in one selection.
func windowsQuery(log string, groups []string) string {
	var ids []int
	for _, source := range windowsSources {
		if source.log != log || !slices.Contains(groups, source.group) {
			continue
		}
		if source.ids == nil {
			return "*"
		}
		ids = append(ids, source.ids...)
	}
	slices.Sort(ids)
	var b strings.Builder
	fmt.Fprintf(&b, `<QueryList><Query Id="0" Path="%s">`, log)
	for part := range slices.Chunk(slices.Compact(ids), 20) {
		fmt.Fprintf(&b, `<Select Path="%s">*[System[(EventID=%d`, log, part[0])
		for _, id := range part[1:] {
			fmt.Fprintf(&b, " or EventID=%d", id)
		}
		b.WriteString(")]]</Select>")
	}
	b.WriteString("</Query></QueryList>")
	return b.String()
}

func (c *WindowsEventsCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if c.logs == nil {
		return errWindowsEventsOnly
	}
	if c.publish == nil {
		c.publish = taken(bus.PublishEvent, logger)
	}
	c.parser = newWindowsParser(c.tag, c.groups)
	c.parser.signInsKnown, c.parser.signIns.decoys = c.signInsKnown, c.decoys
	c.witness, _ = ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	c.loadPositions(logger)
	c.openLogs(logger)
	c.savePositions(logger)
	c.readAuditing()

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.stop = func() { cancel(); <-done }
	go func() {
		defer close(done)
		defer c.witness.stop()
		c.follow(ctx, logger)
		for _, event := range c.parser.flush(c.now(), true, c.count) {
			c.send(event)
		}
		c.savePositions(logger)
		for _, f := range c.followed {
			if f.open != nil {
				f.open.close()
			}
		}
	}()
	return nil
}

func (c *WindowsEventsCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

func (c *WindowsEventsCollector) follow(ctx context.Context, logger zerolog.Logger) {
	lastSave, lastAuditing := c.now(), c.now()
	more := false
	for ctx.Err() == nil {
		if !more {
			var open []windowsLog
			for _, f := range c.followed {
				if f.open != nil {
					open = append(open, f.open)
				}
			}
			c.logs.wait(ctx, open)
		}
		more = false
		for _, f := range c.followed {
			if ctx.Err() == nil {
				more = c.readLog(ctx, f, logger) || more
				c.advance(f, logger)
			}
		}
		now := c.now()
		c.pass(ctx, c.parser.flush(now, false, c.count), nil)
		c.openLogs(logger)
		if now.Sub(lastSave) >= windowsSaveEvery {
			c.savePositions(logger)
			lastSave = now
		}
		if now.Sub(lastAuditing) >= 10*time.Minute {
			c.readAuditing()
			lastAuditing = now
		}
		c.witness.check(c.impaired(), false, false)
	}
}

// impaired is true when a chosen log cannot be read, although Windows keeps it.
func (c *WindowsEventsCollector) impaired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.followed, func(f *followedLog) bool {
		return f.status.State == "no_rights" || f.status.State == "failed"
	})
}

// readLog takes one turn of waiting records from a log.
func (c *WindowsEventsCollector) readLog(ctx context.Context, f *followedLog, logger zerolog.Logger) bool {
	if f.open == nil {
		return false
	}
	more, err := f.open.read(windowsTurn, func(text string) bool {
		record := decodeWindowsRecord(text)
		if record == nil {
			c.count(func() { f.status.Records++; f.status.Unreadable++ })
			c.witness.check(c.impaired(), true, false)
			return ctx.Err() == nil
		}
		if record.number > 0 && record.number <= f.last {
			c.gap(f, 0, "the log was cleared and its records are numbered from the start", logger)
		}
		events := c.parser.parse(record, c.now(), &f.status, c.count)
		if !c.pass(ctx, events, f) {
			return false // the engine stops; the record is read again at the next start
		}
		if slices.ContainsFunc(events, core.IsCut) {
			c.gap(f, 0, "one was too large and only a part of it was kept", logger)
		}
		at := record.at
		c.count(func() {
			f.status.Records++
			if !at.IsZero() {
				f.status.LastRecord = &at
			}
		})
		if record.number > 0 {
			f.position, f.last = record.number, record.number
			f.since++
		}
		c.witness.check(c.impaired(), true, true)
		return ctx.Err() == nil
	})
	if err == nil {
		// When the engine stops, a record may be left that was not passed on.
		f.drained, f.behind = (f.drained || !more) && ctx.Err() == nil, more
		return more
	}
	// The log service restarted, or records were overwritten before they were
	// read. Go on after the last record.
	logger.Warn().Err(err).Str("log", f.name).Msg("reading a Windows log was interrupted; it is opened again")
	f.open.close()
	f.open = nil
	f.retry = c.now().Add(windowsPublishPause)
	c.count(func() { f.status.State, f.status.Detail = "waiting", "it is opened again" })
	return false
}

// advance moves the place past records that nobody asked for, and notices a log
// that was cleared, overwritten or turned off.
func (c *WindowsEventsCollector) advance(f *followedLog, logger zerolog.Logger) {
	now := c.now()
	if f.open == nil || !f.behind && now.Sub(f.marked) < windowsMarkEvery {
		return
	}
	info, err := c.logs.info(f.name)
	if err != nil {
		return
	}
	if !info.enabled {
		f.open.close()
		f.open, f.retry = nil, time.Time{} // openLogs says so
		return
	}
	if f.behind {
		// What lies between the place and the oldest record was not read.
		if lost := info.oldest - f.position - 1; lost > 0 && info.newest >= f.position {
			c.gap(f, lost, "they were overwritten before they were read", logger)
			f.position = info.oldest - 1
		}
		f.mark, f.marked, f.since, f.drained = 0, now, 0, false
		return
	}
	if f.drained {
		f.position = max(f.position, f.mark)
	}
	switch {
	case info.newest == 0:
		if f.position > 0 && !f.emptied {
			c.gap(f, 0, "the log was cleared", logger)
		}
		f.emptied = true
	case info.newest < f.position:
		c.gap(f, 0, "the log was cleared and its records are numbered from the start", logger)
		f.position, f.last = info.newest, 0
	case f.mark > 0 && !f.emptied:
		// Everything was replaced since the last mark. What was handed over in
		// this time is not lost, but the log counts records of other kinds too.
		if lost := min(info.oldest-f.mark-1, info.newest-f.mark-f.since); lost > 0 {
			c.gap(f, lost, "the log was cleared or overwritten within seconds, so some of them may not have been read", logger)
		}
	}
	f.emptied = info.newest == 0
	f.mark, f.marked, f.since, f.drained = info.newest, now, 0, false
}

func (c *WindowsEventsCollector) send(event *core.SecurityEvent) bool {
	core.HoldCommandLines(event)
	return c.publish(event)
}

// pass publishes events. It tries again until it works or the engine stops.
func (c *WindowsEventsCollector) pass(ctx context.Context, events []*core.SecurityEvent, f *followedLog) bool {
	for _, event := range events {
		for !c.send(event) {
			c.witness.check(true, false, false)
			select {
			case <-ctx.Done():
				return false
			case <-time.After(windowsPublishPause):
			}
		}
		if f != nil {
			c.count(func() { f.status.Events++ })
		}
	}
	return true
}

func (c *WindowsEventsCollector) count(change func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change()
}

func (c *WindowsEventsCollector) gap(f *followedLog, missing int64, what string, logger zerolog.Logger) {
	now := c.now()
	c.count(func() {
		f.status.Gaps++
		f.status.Missing += uint64(max(missing, 0))
		f.status.LastGap = now.UTC().Format(time.RFC3339) + ": " + what
	})
	logger.Warn().Str("log", f.name).Int64("missing", missing).Msg("records of a Windows log are missing: " + what)
}

// openLogs opens what is not open yet and can be tried again.
func (c *WindowsEventsCollector) openLogs(logger zerolog.Logger) {
	now := c.now()
	for _, f := range c.followed {
		if f.open != nil || now.Before(f.retry) {
			continue
		}
		f.retry = now.Add(windowsRetry)
		state, detail := "reading", ""
		info, err := c.logs.info(f.name)
		if err == nil && !info.enabled {
			state, detail = "turned_off", "Windows does not write this log. Turn it on in Event Viewer or with wevtutil if you want these records."
			if f.wasRead {
				f.wasRead = !c.send(c.parser.turnedOff(f.name, now)) // else it is tried again
			}
		} else if err == nil {
			f.open, err = c.logs.open(f.name, f.query, c.startAt(f, info, logger))
			f.wasRead = f.wasRead || err == nil
		}
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			state, detail = "not_installed", "This computer has no such log."
		case errors.Is(err, fs.ErrPermission):
			state, detail = "no_rights", "Only an administrator may read this log. Run the engine as a service or as administrator."
		default:
			state, detail = "failed", err.Error()
		}
		c.count(func() { f.status.State, f.status.Detail = state, detail })
		if state != "reading" && f.warned != state {
			logger.Warn().Str("log", f.name).Str("state", state).Strs("groups", f.groups).Msg(detail)
		}
		f.warned = state
	}
}

// startAt finds the place to go on, and notices records that are gone.
func (c *WindowsEventsCollector) startAt(f *followedLog, info windowsLogInfo, logger zerolog.Logger) int64 {
	switch {
	case f.position < 0: // never read before: only new records
		f.position = info.newest
	case info.newest == 0 && f.position > 0:
		// The place stays, because Windows goes on with the old numbers.
		if !f.emptied {
			c.gap(f, 0, "the log was cleared", logger)
		}
	case info.newest < f.position:
		c.gap(f, max(info.oldest-1, 0), "the log was cleared and its records are numbered from the start", logger)
		f.position = 0
	case info.oldest > f.position+1:
		c.gap(f, info.oldest-f.position-1, "they were cleared or overwritten before they were read", logger)
		f.position = info.oldest - 1
	}
	if waiting := info.newest - f.position; waiting > maxWindowsBacklog {
		c.count(func() { f.status.Skipped += uint64(waiting - maxWindowsBacklog) }) // #nosec G115 -- larger than the limit
		logger.Warn().Str("log", f.name).Int64("skipped", waiting-maxWindowsBacklog).Msg("too many old records wait in a Windows log; the oldest are skipped")
		f.position = info.newest - maxWindowsBacklog
	}
	f.last, f.mark, f.since, f.drained, f.behind, f.emptied = 0, 0, 0, false, false, info.newest == 0
	return f.position
}

func (c *WindowsEventsCollector) readAuditing() {
	silent, err := c.logs.unaudited(c.groups)
	c.count(func() { c.silent, c.audited = silent, err == nil })
}

// Status says what is read, and what is missing.
func (c *WindowsEventsCollector) Status() WindowsEventsStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := WindowsEventsStatus{NotAudited: append([]string{}, c.silent...), AuditingKnown: c.audited}
	for _, f := range c.followed {
		out.Logs = append(out.Logs, f.status)
	}
	return out
}

// WindowsLogs reports the running windows_events source, or nil.
func (m *Manager) WindowsLogs() *WindowsEventsStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.collectors {
		if w, ok := c.(*WindowsEventsCollector); ok {
			status := w.Status()
			return &status
		}
	}
	return nil
}

func (c *WindowsEventsCollector) loadPositions(logger zerolog.Logger) {
	if c.stateFile == "" {
		logger.Warn().Msg("no folder for the place in the Windows logs; records written while the engine is stopped are not read")
		return
	}
	data, err := os.ReadFile(c.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var saved map[string]int64
	if err != nil || len(data) > 64<<10 || json.Unmarshal(data, &saved) != nil {
		logger.Warn().Msg("the saved place in the Windows logs cannot be read; reading from now, so records may be missing")
		return
	}
	for _, f := range c.followed {
		if at, ok := saved[f.name]; ok && at >= 0 {
			f.position, f.saved, f.told = at, at, at
		}
	}
}

func (c *WindowsEventsCollector) savePositions(logger zerolog.Logger) {
	places, changed, waits, now := map[string]int64{}, false, c.parser.waits(), c.now()
	for _, f := range c.followed {
		switch {
		case !waits || f.told > f.position || f.told < 0: // or the log begins again
			f.told, f.nextAt = f.position, time.Time{}
		case f.nextAt.IsZero():
			f.next, f.nextAt = f.position, now
		case now.Sub(f.nextAt) > longestWait:
			f.told, f.next, f.nextAt = min(f.next, f.position), f.position, now
		}
		if f.position >= 0 {
			places[f.name] = f.told
			changed = changed || f.told != f.saved
		}
	}
	if c.stateFile == "" || !changed {
		return
	}
	data, err := json.Marshal(places)
	dir := filepath.Dir(c.stateFile)
	if err == nil && !c.folderReady {
		if err = os.MkdirAll(dir, 0o700); err == nil {
			err = core.RestrictPrivatePath(dir, true)
		}
		c.folderReady = err == nil
	}
	if err == nil {
		err = core.WritePrivateFile(c.stateFile, append(data, '\n'))
	}
	if err != nil {
		logger.Error().Err(err).Msg("the place in the Windows logs cannot be saved; records may repeat after a restart")
		return
	}
	for _, f := range c.followed {
		f.saved = f.told
	}
}
