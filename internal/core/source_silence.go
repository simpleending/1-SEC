package core

// A log that stops coming looks like a quiet night. This watch raises one alert
// when a source cannot be read or is quiet for much longer than usual, and one
// when it is back.

import (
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
)

const (
	silenceModule = "source_watch"
	silenceFile   = "source-watch.json"

	// How long an ordinary quiet time of a source is must be known first. Two
	// weeks hold two weekends. Sources that rarely send are never judged.
	silenceLearnDays  = 14
	silenceActiveDays = 7
	silenceForgetDays = 28
	silenceLeast      = 6 * time.Hour
	maxSilenceSources = 512
)

var silenceCheck = 15 * time.Second

// SilenceConfig controls the alerts about the log sources themselves.
type SilenceConfig struct {
	Enabled         bool   `yaml:"enabled"`
	UnreadableAfter string `yaml:"unreadable_after,omitempty"` // default 5m
	// Learn also reports a source that is quiet for more than twice its longest
	// quiet time. Sources with expect_every do not need it.
	Learn bool `yaml:"learn"`
}

func (c SilenceConfig) unreadableAfter() time.Duration {
	d, err := ParseLongDuration(c.UnreadableAfter)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func (c SilenceConfig) validate() error {
	if c.UnreadableAfter == "" {
		return nil
	}
	if d, err := ParseLongDuration(c.UnreadableAfter); err != nil || d < 30*time.Second || d > 24*time.Hour {
		return fmt.Errorf("alerts.silence.unreadable_after %q must be 30s to 24h", c.UnreadableAfter)
	}
	return nil
}

// CheckExpectEvery reads the longest quiet time that the user allows a source.
func CheckExpectEvery(setting, text string) error {
	if text == "" {
		return nil
	}
	if d, err := ParseLongDuration(text); err != nil || d < time.Minute || d > maxExceptionLife {
		return fmt.Errorf("%s %q must be 1m to 365d, such as 2h or 3d", setting, text)
	}
	return nil
}

// SyslogSource is the key of the syslog receiver. Its senders add their address
// after a zero byte.
const SyslogSource = "syslog"

// SourceReading is what one source did so far.
type SourceReading struct {
	Key         string // stays the same over restarts
	Name        string // for the alert; may hold a path
	Label       string // for the status, without private values
	Path        string // where it comes from, so that an exception can name it
	Problem     string // why it cannot be read now
	Lines       uint64 // since the start of this process
	ExpectEvery string
	NoLearn     bool          // only ExpectEvery counts, because its parts are watched too
	remembered  bool          // a syslog sender that did not send since the start
	Patience    time.Duration // at least this long before "cannot be read" is an alert
}

type sourceOutage struct {
	Kind    string    `json:"kind"` // unreadable or quiet
	Since   time.Time `json:"since"`
	AlertID string    `json:"alert_id"`
}

type sourceMemory struct {
	First time.Time `json:"first"`
	// The longest quiet time in seconds that ended on a day with lines.
	Days     map[string]int64 `json:"days"`
	Quiet    int64            `json:"quiet"` // seconds without a line while it could be read
	LastLine *time.Time       `json:"last_line,omitempty"`
	Seen     time.Time        `json:"seen"` // last time the source existed
	Outage   *sourceOutage    `json:"outage,omitempty"`

	lines   uint64
	started bool
	broken  time.Duration // how long the present state lasts
	healthy time.Duration
	label   string
}

// SourceWatch keeps what it learned in a small file.
type SourceWatch struct {
	mu      sync.Mutex
	cfg     SilenceConfig
	path    string
	memory  map[string]*sourceMemory
	last    time.Time
	saved   time.Time
	engine  *Engine
	read    func() []SourceReading
	current map[string]bool
	omitted int
	problem string
}

// WatchSources starts the watch. read returns all sources of this engine.
func (e *Engine) WatchSources(read func() []SourceReading) {
	if !e.Config.Alerts.Silence.Enabled || e.sourceWatch.Load() != nil {
		return
	}
	w := newSourceWatch(e, read)
	e.sourceWatch.Store(w)
	e.background.Go(func() {
		ticker := time.NewTicker(silenceCheck)
		defer ticker.Stop()
		for {
			select {
			case <-e.ctx.Done():
				w.save()
				return
			case now := <-ticker.C:
				w.check(now)
			}
		}
	})
}

func newSourceWatch(e *Engine, read func() []SourceReading) *SourceWatch {
	w := &SourceWatch{cfg: e.Config.Alerts.Silence, path: filepath.Join(e.Config.Bus.DataDir, silenceFile), memory: map[string]*sourceMemory{}, engine: e, read: read}
	data, err := os.ReadFile(w.path)
	if err == nil {
		err = json.Unmarshal(data, &w.memory)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) || w.memory == nil {
		e.Logger.Warn().Err(err).Msg("what was known about quiet log sources could not be read; learning starts again")
		w.problem = "learning started again, because the saved file was damaged"
		w.memory = map[string]*sourceMemory{}
	}
	for key, m := range w.memory {
		if m == nil {
			delete(w.memory, key)
		} else if m.Days == nil {
			m.Days = map[string]int64{}
		}
	}
	return w
}

// limit is how long the source may be quiet, or 0 while nobody can say.
func (m *sourceMemory) limit(expect string, learn bool, now time.Time) time.Duration {
	if d, err := ParseLongDuration(expect); err == nil && d > 0 {
		return d
	}
	if !learn || len(m.Days) < silenceActiveDays || now.Sub(m.First) < days(silenceLearnDays) {
		return 0
	}
	longest := int64(0)
	for _, seconds := range m.Days {
		longest = max(longest, seconds)
	}
	return max(2*time.Duration(longest)*time.Second, silenceLeast)
}

func (w *SourceWatch) check(now time.Time) {
	readings := w.read() // takes the locks of the readers, so not under ours
	type change struct {
		r      SourceReading
		outage sourceOutage
		back   bool
		last   *time.Time
		limit  time.Duration
	}
	var changes []change
	w.mu.Lock()
	// The time that passed while this computer slept is no quiet time.
	step := min(max(now.Sub(w.last), 0), 2*silenceCheck)
	if w.last.IsZero() {
		step = 0
	}
	w.last = now
	readings = w.withRemembered(readings)
	w.current, w.omitted = map[string]bool{}, 0
	for _, r := range readings {
		if w.current[r.Key] {
			continue // the same log is listed twice
		}
		m := w.memory[r.Key]
		if m == nil {
			if len(w.memory) >= maxSilenceSources && !w.forgetOne() {
				w.omitted++
				continue
			}
			m = &sourceMemory{First: now.UTC(), Days: map[string]int64{}}
			w.memory[r.Key] = m
		}
		w.current[r.Key] = true
		m.label = r.Label
		if !r.remembered {
			m.Seen = now.UTC()
		}
		lines := m.started && r.Lines != m.lines || !m.started && r.Lines > 0
		m.lines, m.started = r.Lines, true

		if r.Problem != "" {
			m.broken, m.healthy = m.broken+step, 0
			if m.Outage == nil && m.broken >= max(w.cfg.unreadableAfter(), r.Patience) {
				m.Outage = &sourceOutage{Kind: "unreadable", Since: now.Add(-m.broken).UTC()}
				changes = append(changes, change{r: r, outage: *m.Outage, last: m.LastLine})
			}
			continue
		}
		m.healthy, m.broken = m.healthy+step, 0
		wasQuiet := m.Quiet + int64(step.Round(time.Second)/time.Second)
		if lines {
			at := now.UTC()
			m.LastLine, m.Quiet = &at, 0
		} else {
			m.Quiet = wasQuiet
		}
		if m.Outage != nil {
			// A reader that comes and goes must not send an alert each time.
			if m.Outage.Kind == "quiet" && lines || m.Outage.Kind == "unreadable" && (lines || m.healthy >= w.cfg.unreadableAfter()) {
				changes = append(changes, change{r: r, outage: *m.Outage, back: true})
				m.Outage = nil // this quiet time is not learned
			}
			continue
		}
		if lines {
			day := now.Format(time.DateOnly)
			m.Days[day] = max(m.Days[day], wasQuiet)
			for d := range m.Days {
				if d < now.AddDate(0, 0, -silenceForgetDays).Format(time.DateOnly) {
					delete(m.Days, d)
				}
			}
			continue
		}
		if limit := m.limit(r.ExpectEvery, w.cfg.Learn && !r.NoLearn, now); limit > 0 && time.Duration(m.Quiet)*time.Second >= limit {
			since := now.Add(-time.Duration(m.Quiet) * time.Second)
			if m.LastLine != nil {
				since = *m.LastLine
			}
			m.Outage = &sourceOutage{Kind: "quiet", Since: since.UTC()}
			changes = append(changes, change{r: r, outage: *m.Outage, last: m.LastLine, limit: limit})
		}
	}
	for key, m := range w.memory { // removed from the settings, or a sender that is gone for good
		if now.Sub(m.Seen) > days(silenceForgetDays) {
			delete(w.memory, key)
		}
	}
	w.mu.Unlock()

	for _, c := range changes {
		if c.back {
			w.back(c.r, c.outage, now)
			continue
		}
		id := w.raise(c.r, c.outage, c.last, c.limit)
		w.mu.Lock()
		if m := w.memory[c.r.Key]; m != nil && m.Outage != nil {
			m.Outage.AlertID = id
		}
		w.mu.Unlock()
	}
	if len(changes) > 0 || now.Sub(w.saved) >= 5*time.Minute {
		w.saved = now
		w.save()
	}
}

// withRemembered adds the syslog senders of earlier runs. The receiver itself
// knows a sender only after its first message.
func (w *SourceWatch) withRemembered(readings []SourceReading) []SourceReading {
	known, syslog := map[string]bool{}, false
	for _, r := range readings {
		known[r.Key] = true
		syslog = syslog || r.Key == SyslogSource
	}
	if !syslog {
		return readings
	}
	for key, m := range w.memory {
		if sender, ok := strings.CutPrefix(key, SyslogSource+"\x00"); ok && !known[key] {
			readings = append(readings, SourceReading{Key: key, Name: "the syslog sender " + sender, Label: "syslog sender", Path: "syslog:" + sender, Lines: m.lines, remembered: true})
		}
	}
	return readings
}

// forgetOne makes room. It never drops a source that was learned or is silent,
// so invented senders cannot push real ones out.
func (w *SourceWatch) forgetOne() bool {
	oldest := ""
	for key, m := range w.memory {
		if m.Outage == nil && len(m.Days) < silenceActiveDays && !w.current[key] && (oldest == "" || m.Seen.Before(w.memory[oldest].Seen)) {
			oldest = key
		}
	}
	delete(w.memory, oldest)
	return oldest != ""
}

func (w *SourceWatch) save() {
	w.mu.Lock()
	data, err := json.Marshal(w.memory)
	w.mu.Unlock()
	if err == nil {
		err = WritePrivateFile(w.path, data)
	}
	if err != nil {
		w.engine.Logger.Warn().Err(err).Msg("what is known about quiet log sources could not be saved")
	}
}

func (w *SourceWatch) raise(r SourceReading, o sourceOutage, last *time.Time, limit time.Duration) string {
	kind, title := "source_unreadable", "Log Source Cannot Be Read"
	text := fmt.Sprintf("1-SEC cannot read %s: %s. It tries again all the time, but nothing in this source is checked meanwhile.", r.Name, r.Problem)
	fixes := []string{"Check that the file or service exists and that 1-SEC may read it", "If you removed the source, remove it from collectors.sources too"}
	if o.Kind == "quiet" {
		kind, title = "source_quiet", "Log Source Went Quiet"
		text = fmt.Sprintf("Nothing comes from %s, although it can be read. 1-SEC expects something at least every %s. ", r.Name, roundTime(limit))
		if last != nil {
			text += "The last line came on " + last.Local().Format("2006-01-02 15:04") + "."
		} else {
			text += "It has sent nothing since 1-SEC watches it."
		}
		text += " The program that writes it may be stopped, may write to another place, or somebody switched logging off."
		fixes = []string{"Check that the program still runs and writes its log", "If this quiet time is normal, set expect_every for this source to a longer time"}
	}
	event := NewSecurityEvent(silenceModule, kind, SeverityMedium, text)
	event.ObservationOnly = true
	event.Details["file_path"] = r.Path
	alert := NewAlert(event, title, text)
	alert.Metadata["source_name"] = r.Name
	alert.Metadata["since"] = o.Since.Format(time.RFC3339)
	alert.Mitigations = fixes
	w.engine.Pipeline.Process(alert)
	return alert.ID
}

func (w *SourceWatch) back(r SourceReading, o sourceOutage, now time.Time) {
	text := fmt.Sprintf("1-SEC gets lines from %s again after %s.", r.Name, roundTime(now.Sub(o.Since)))
	if o.Kind == "unreadable" {
		text = fmt.Sprintf("1-SEC can read %s again after %s. Lines from that time may be missing.", r.Name, roundTime(now.Sub(o.Since)))
	}
	event := NewSecurityEvent(silenceModule, "source_back", SeverityInfo, text)
	event.ObservationOnly = true
	event.Details["file_path"] = r.Path
	alert := NewAlert(event, "Log Source Is Back", text)
	alert.Metadata["source_name"] = r.Name
	alert.Metadata["outage_alert"] = o.AlertID
	w.engine.Pipeline.Process(alert)
	if first := w.engine.Pipeline.GetAlertByID(o.AlertID); first != nil && first.Status == AlertStatusOpen {
		w.engine.Pipeline.UpdateAlertStatus(o.AlertID, AlertStatusResolved)
	}
}

func roundTime(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%.0f days", d.Hours()/24)
	case d >= 2*time.Hour:
		return fmt.Sprintf("%.0f hours", d.Hours())
	case d >= 2*time.Minute:
		return fmt.Sprintf("%.0f minutes", d.Minutes())
	}
	return fmt.Sprintf("%.0f seconds", d.Seconds())
}

// SourceWatchStatus counts the sources. Silent ones are named by their kind and
// place in the settings only.
type SourceWatchStatus struct {
	Sources  int            `json:"sources"`
	Learning int            `json:"learning"` // no limit for quiet times is known yet
	Omitted  int            `json:"omitted,omitempty"`
	Silent   []SilentSource `json:"silent"`
	Problem  string         `json:"problem,omitempty"`
}

type SilentSource struct {
	Source string    `json:"source"`
	Kind   string    `json:"kind"`
	Since  time.Time `json:"since"`
}

// SourceWatchStatus is nil when the watch is off.
func (e *Engine) SourceWatchStatus() *SourceWatchStatus {
	w := e.sourceWatch.Load()
	if w == nil {
		return nil
	}
	readings := w.read()
	w.mu.Lock()
	defer w.mu.Unlock()
	readings = w.withRemembered(readings)
	s := &SourceWatchStatus{Sources: len(w.current), Omitted: w.omitted, Silent: []SilentSource{}, Problem: w.problem}
	now := time.Now()
	for _, r := range readings {
		m := w.memory[r.Key]
		if m == nil || !w.current[r.Key] {
			continue
		}
		if !r.NoLearn && m.limit(r.ExpectEvery, w.cfg.Learn, now) == 0 {
			s.Learning++
		}
		if m.Outage != nil {
			s.Silent = append(s.Silent, SilentSource{m.label, m.Outage.Kind, m.Outage.Since})
		}
	}
	slices.SortFunc(s.Silent, func(a, b SilentSource) int { return a.Since.Compare(b.Since) })
	return s
}
