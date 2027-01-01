package ransomware

// Warns when a backup is missing, old, or was never restored as a test. It only
// reads what the backup program left behind: a list that restic or borg wrote,
// the event log of Windows Backup, the newest file in a folder, or a
// backup_status event. No password is needed. What cannot be read is unknown.

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxBackups          = 64
	maxBackupRecord     = 64 << 20
	maxBackupFiles      = 1_000_000 // files looked at in one folder
	defaultBackupHours  = 48
	defaultRestoreDays  = 180
	defaultBackupState  = "./data/ransomware-backups.json"
	backupCheckEvery    = time.Hour
	untestedEvery       = 7 * 24 * time.Hour
	clockDifference     = 10 * time.Minute
	windowsBackupMaxLog = 1 << 20
)

// backupPlan is one entry of the setting backups.
type backupPlan struct {
	name, from, path, match, restoreFile string
	maxAge, restoreAge                   time.Duration
}

// backupMemory is kept over a restart, so that a disk which is unplugged most of
// the time does not make the last backup unknown, and no day has two alerts.
type backupMemory struct {
	Last     time.Time `json:"last_backup,omitzero"`
	Restored time.Time `json:"last_restore_test,omitzero"`
	Told     time.Time `json:"last_alert,omitzero"`
	ToldWhat string    `json:"last_alert_about,omitempty"`
}

// BackupStatus is what is known about one backup.
type BackupStatus struct {
	Name     string     `json:"name"`
	State    string     `json:"state"` // current, old, missing or unknown
	Last     *time.Time `json:"last_backup"`
	Restored *time.Time `json:"last_restore_test"`
	Problem  string     `json:"problem,omitempty"`
	Checked  *time.Time `json:"checked_at"`
}

type backupWatch struct {
	plans     []backupPlan
	stateFile string
	now       func() time.Time
	report    func(backupFinding)
	warn      func(string, error)
	again     chan struct{}

	checking sync.Mutex
	mu       sync.Mutex
	memory   map[string]backupMemory
	status   map[string]BackupStatus
}

type backupFinding struct {
	severity core.Severity
	name     string
	kind     string
	title    string
	text     string
	last     time.Time
	maxAge   time.Duration
}

var errNoBackup = errors.New("no backup is recorded")

func backupSettings(settings map[string]any) ([]backupPlan, error) {
	raw, set := settings["backups"]
	if !set || raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > maxBackups {
		return nil, fmt.Errorf("backups must list 1 to %d backups", maxBackups)
	}
	var plans []backupPlan
	for n, entry := range list {
		fields, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("backups: entry %d needs name and from", n+1)
		}
		p := backupPlan{maxAge: defaultBackupHours * time.Hour, restoreAge: defaultRestoreDays * 24 * time.Hour}
		text := map[string]*string{"name": &p.name, "from": &p.from, "path": &p.path, "match": &p.match, "restore_test_file": &p.restoreFile}
		for key, value := range fields {
			switch target := text[key]; {
			case target != nil:
				s, ok := value.(string)
				if s = strings.TrimSpace(s); !ok || s == "" || len(s) > 4096 {
					return nil, fmt.Errorf("backups: %s of entry %d must be quoted text", key, n+1)
				}
				*target = s
			case key == "max_age_hours":
				hours, ok := core.PositiveSetting(fields, key)
				if !ok || hours > 24*366 {
					return nil, fmt.Errorf("backups: max_age_hours of entry %d must be from 1 to 8784", n+1)
				}
				p.maxAge = time.Duration(hours * float64(time.Hour))
			case key == "restore_test_days":
				days, ok := core.PositiveSetting(fields, key)
				if value != 0 && value != 0.0 && (!ok || days > 3660) {
					return nil, fmt.Errorf("backups: restore_test_days of entry %d must be from 1 to 3660, or 0 for no check", n+1)
				}
				p.restoreAge = time.Duration(days * 24 * float64(time.Hour))
			default:
				return nil, fmt.Errorf("backups: entry %d has the unknown setting %q", n+1, core.PlainText(key, 60))
			}
		}
		if p.name == "" || slices.ContainsFunc(plans, func(o backupPlan) bool { return o.name == p.name }) {
			return nil, fmt.Errorf("backups: entry %d needs a name of its own", n+1)
		}
		switch p.from {
		case "folder", "restic", "borg":
			if !filepath.IsAbs(p.path) {
				return nil, fmt.Errorf("backups: %s needs path with the full path", p.name)
			}
		case "windows":
			if runtime.GOOS != "windows" {
				return nil, fmt.Errorf("backups: %s: from: windows works only on Windows", p.name)
			}
			fallthrough
		case "report":
			if p.path != "" {
				return nil, fmt.Errorf("backups: %s: path has no use with from: %s", p.name, p.from)
			}
		default:
			return nil, fmt.Errorf("backups: from of %s must be folder, restic, borg, windows or report", p.name)
		}
		if p.match != "" && p.from != "restic" && p.from != "borg" {
			return nil, fmt.Errorf("backups: %s: match works only with restic and borg", p.name)
		}
		if p.restoreFile != "" && !filepath.IsAbs(p.restoreFile) {
			return nil, fmt.Errorf("backups: restore_test_file of %s needs the full path", p.name)
		}
		plans = append(plans, p)
	}
	return plans, nil
}

func (i *Interceptor) startBackups(ctx context.Context, settings map[string]any) error {
	i.backups = nil
	plans, err := backupSettings(settings)
	if err != nil || len(plans) == 0 {
		return err
	}
	w := newBackupWatch(plans, defaultBackupState, i.reportBackup)
	if value, set := settings["backup_state_file"]; set {
		text, ok := value.(string)
		if !ok || text == "" {
			return errors.New("backup_state_file must be quoted text")
		}
		w.stateFile = text
	}
	w.warn = func(text string, err error) { i.logger.Warn().Err(err).Msg(text) }
	w.load()
	i.backups = w
	i.background(func() { w.run(ctx) })
	return nil
}

func newBackupWatch(plans []backupPlan, stateFile string, report func(backupFinding)) *backupWatch {
	return &backupWatch{plans: plans, stateFile: stateFile, now: time.Now, report: report, warn: func(string, error) {}, again: make(chan struct{}, 1),
		memory: map[string]backupMemory{}, status: map[string]BackupStatus{}}
}

// load reads what was known before. A damaged file costs only that memory.
func (w *backupWatch) load() {
	f, err := os.Open(w.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		defer f.Close()
		err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&w.memory)
	}
	if err != nil || w.memory == nil {
		w.memory = map[string]backupMemory{}
		w.warn("the saved times of earlier backups could not be read", err)
	}
}

func (w *backupWatch) save() {
	w.mu.Lock()
	known := map[string]backupMemory{}
	for _, p := range w.plans {
		known[p.name] = w.memory[p.name]
	}
	data, err := json.MarshalIndent(known, "", "  ")
	w.mu.Unlock()
	if err == nil {
		err = os.MkdirAll(filepath.Dir(w.stateFile), 0o700)
	}
	if err == nil {
		err = core.WritePrivateFile(w.stateFile, data)
	}
	if err != nil {
		w.warn("the times of the backups could not be saved", err)
	}
}

func (w *backupWatch) run(ctx context.Context) {
	ticker := time.NewTicker(backupCheckEvery)
	defer ticker.Stop()
	for {
		w.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-w.again:
		}
	}
}

// check looks at every backup once.
func (w *backupWatch) check(ctx context.Context) {
	w.checking.Lock()
	defer w.checking.Unlock()
	for _, p := range w.plans {
		last, note, err := p.newest(ctx, w.now())
		if ctx.Err() != nil {
			return
		}
		if f, tell := w.judge(p, last, note, err); tell {
			w.report(f)
		}
	}
	w.save()
}

// reported takes a backup_status event. asset_id names the backup.
func (w *backupWatch) reported(event *core.SecurityEvent) {
	name := getStringDetail(event, "asset_id")
	now := w.now()
	at := func(key string) time.Time {
		t, err := time.Parse(time.RFC3339, getStringDetail(event, key))
		if err != nil || t.After(now.Add(clockDifference)) {
			return time.Time{}
		}
		return t
	}
	for _, p := range w.plans {
		if p.name != name {
			continue
		}
		w.mu.Lock()
		m := w.memory[name]
		if t := at("backup_at"); p.from == "report" && t.After(m.Last) {
			m.Last = t
		}
		if t := at("restore_test_at"); getStringDetail(event, "restore_test_result") == "passed" && t.After(m.Restored) {
			m.Restored = t
		}
		w.memory[name] = m
		w.mu.Unlock()
		select {
		case w.again <- struct{}{}:
		default:
		}
	}
}

// judge compares what was found with what was known, and decides about an alert.
func (w *backupWatch) judge(p backupPlan, last time.Time, note string, err error) (f backupFinding, tell bool) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	m := w.memory[p.name]
	before := m.Last
	s := BackupStatus{Name: p.name, State: "unknown", Checked: &now}
	f = backupFinding{name: p.name, severity: core.SeverityMedium, maxAge: p.maxAge}
	if p.from == "report" {
		last, err = m.Last, nil
		if last.IsZero() {
			err = errors.New("no backup_status event with this asset_id has arrived yet")
		}
	}
	if err == nil && last.After(now.Add(clockDifference)) {
		err = fmt.Errorf("the newest backup has a time in the future (%s)", last.UTC().Format(time.RFC3339))
	}
	lost := !before.IsZero() && (errors.Is(err, errNoBackup) || err == nil && last.Before(before.Add(-time.Second)))
	switch {
	case err == nil:
		m.Last = last
	case errors.Is(err, errNoBackup):
		m.Last = time.Time{}
	default:
		s.Problem = core.PlainText(err.Error(), 300)
	}
	if info, err := os.Stat(p.restoreFile); p.restoreFile != "" && err == nil && info.ModTime().After(m.Restored) && !info.ModTime().After(now.Add(clockDifference)) {
		m.Restored = info.ModTime()
	}
	age := now.Sub(m.Last)
	said := note
	switch {
	case errors.Is(err, errNoBackup):
		s.State, f.kind, f.title = "missing", "backup_missing", "No Backup Found"
		f.text = fmt.Sprintf("No finished backup was found for %s.", p.name)
	case m.Last.IsZero():
		f.kind, f.title, f.severity = "backup_unknown", "Backup State Is Unknown", core.SeverityLow
		f.text = fmt.Sprintf("It is unknown whether %s has a backup: %s.", p.name, s.Problem)
	case age > p.maxAge:
		s.State, f.kind, f.title = "old", "backup_old", "Backup Is Too Old"
		f.text = fmt.Sprintf("The last known backup of %s is from %s, %s ago. The limit is %s.", p.name, m.Last.UTC().Format("2006-01-02 15:04 UTC"), plainAge(age), plainAge(p.maxAge))
		if s.Problem != "" {
			said = "A newer one could exist, because the source cannot be read now: " + s.Problem + "."
		}
	default:
		s.State = "current"
	}
	if lost {
		f.kind, f.title = "backup_gone", "Newest Backup Disappeared"
		f.text = fmt.Sprintf("The backup of %s from %s is no longer there. Attackers delete backups before they encrypt. Somebody may also have removed it on purpose.", p.name, before.UTC().Format("2006-01-02 15:04 UTC"))
	}
	untested := p.restoreAge > 0 && now.Sub(m.Restored) > p.restoreAge
	if untested {
		test := "No test has shown yet that it can be restored."
		if !m.Restored.IsZero() {
			test = fmt.Sprintf("The last successful restore test is %s old.", plainAge(now.Sub(m.Restored)))
		}
		if f.kind == "" {
			f.kind, f.title, f.severity = "backup_untested", "Backup Was Not Tested", core.SeverityLow
			f.text = fmt.Sprintf("The backup of %s is recent.", p.name)
		}
		said = strings.TrimSpace(said + " " + test)
	}
	if said != "" {
		f.text += " " + said
	}
	f.last = m.Last
	every := 24 * time.Hour
	if f.kind == "backup_untested" {
		every = untestedEvery
	}
	if f.kind != "" && (now.Sub(m.Told) >= every || m.Told.After(now) || f.kind != m.ToldWhat && m.ToldWhat != "backup_gone" && f.severity >= core.SeverityMedium) {
		tell = true
		m.Told, m.ToldWhat = now, f.kind
	}
	w.memory[p.name] = m
	if !m.Last.IsZero() {
		s.Last = &m.Last
	}
	if !m.Restored.IsZero() {
		s.Restored = &m.Restored
	}
	w.status[p.name] = s
	return f, tell
}

func plainAge(d time.Duration) string {
	if d < 72*time.Hour {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
}

func (w *backupWatch) snapshot() []BackupStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	var list []BackupStatus
	for _, p := range w.plans {
		s, ok := w.status[p.name]
		if !ok {
			s = BackupStatus{Name: p.name, State: "unknown", Problem: "not checked yet"}
		}
		list = append(list, s)
	}
	return list
}

// newest finds the time of the last finished backup.
func (p backupPlan) newest(ctx context.Context, now time.Time) (time.Time, string, error) {
	switch p.from {
	case "folder":
		return newestFile(ctx, p.path, now)
	case "restic", "borg":
		return p.newestInRecord()
	case "windows":
		return newestWindowsBackup(ctx)
	}
	return time.Time{}, "", nil
}

// newestFile takes the time of the newest file that is not empty.
func newestFile(ctx context.Context, dir string, now time.Time) (newest time.Time, note string, err error) {
	if info, err := os.Stat(dir); err != nil {
		return newest, "", err
	} else if !info.IsDir() {
		return newest, "", errors.New(dir + " is not a folder")
	}
	seen, future, unread := 0, 0, 0
	pace := pacer{}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if path == dir {
				return err
			}
			unread++
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if seen++; seen > maxBackupFiles {
			return fmt.Errorf("the folder holds more than %d files", maxBackupFiles)
		}
		pace.rest(ctx)
		info, err := d.Info()
		if err != nil || info.Size() == 0 {
			return nil
		}
		if info.ModTime().After(now.Add(clockDifference)) {
			future++
		} else if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	switch {
	case err != nil:
		return time.Time{}, "", err
	case newest.IsZero() && future > 0:
		return newest, "", fmt.Errorf("all files have a time in the future")
	case newest.IsZero() && unread > 0:
		return newest, "", fmt.Errorf("%d folders could not be read", unread)
	case newest.IsZero():
		return newest, "", errNoBackup
	case unread > 0:
		note = fmt.Sprintf("%d folders could not be read, so a newer file could exist.", unread)
	}
	return newest, note, nil
}

// newestInRecord reads what "restic snapshots --json" or "borg list --json" wrote.
func (p backupPlan) newestInRecord() (time.Time, string, error) {
	f, err := os.Open(p.path)
	if err != nil {
		return time.Time{}, "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return time.Time{}, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBackupRecord {
		return time.Time{}, "", fmt.Errorf("the record must be a file of at most %d MB", maxBackupRecord>>20)
	}
	read := readRestic
	if p.from == "borg" {
		read = readBorg
	}
	newest, err := read(json.NewDecoder(io.LimitReader(f, maxBackupRecord)), p.match)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("the record %s is not a list of %s: %w", p.path, p.from, err)
	}
	if len(newest) == 0 {
		return time.Time{}, "", errNoBackup
	}
	// With several computers in one place, the one without a new backup counts.
	host := ""
	for name, at := range newest {
		if host == "" || at.Before(newest[host]) || at.Equal(newest[host]) && name < host {
			host = name
		}
	}
	note := ""
	if len(newest) > 1 {
		note = fmt.Sprintf("This is the newest one of %s. The record lists %d computers; set match to follow only one.", core.PlainText(host, 80), len(newest))
	}
	if age := time.Since(info.ModTime()); age > p.maxAge {
		note = strings.TrimSpace(note + fmt.Sprintf(" The record itself was last written %s ago, so a newer backup could exist.", plainAge(age)))
	}
	return newest[host], note, nil
}

func readRestic(d *json.Decoder, match string) (map[string]time.Time, error) {
	var list []struct {
		Time time.Time `json:"time"`
		Host string    `json:"hostname"`
	}
	if err := d.Decode(&list); err != nil {
		return nil, err
	}
	newest := map[string]time.Time{}
	for _, s := range list {
		if match != "" && !strings.EqualFold(s.Host, match) || s.Time.IsZero() {
			continue
		}
		if host := cmp.Or(s.Host, "a computer without a name"); s.Time.After(newest[host]) {
			newest[host] = s.Time
		}
	}
	return newest, nil
}

func readBorg(d *json.Decoder, match string) (map[string]time.Time, error) {
	var list struct {
		Archives *[]struct {
			Name  string `json:"name"`
			Start string `json:"start"`
			Time  string `json:"time"`
		} `json:"archives"`
	}
	if err := d.Decode(&list); err != nil {
		return nil, err
	}
	if list.Archives == nil {
		return nil, errors.New("it has no archives")
	}
	newest := map[string]time.Time{}
	for _, a := range *list.Archives {
		// An archive of this kind is what borg has saved up to an interruption.
		if !strings.HasPrefix(a.Name, match) || strings.Contains(a.Name, ".checkpoint") {
			continue
		}
		text := cmp.Or(a.Start, a.Time)
		at, err := time.Parse(time.RFC3339, text)
		if err != nil { // older versions write the local time without a zone
			at, err = time.ParseInLocation("2006-01-02T15:04:05", text, time.Local)
		}
		if err != nil {
			return nil, fmt.Errorf("unknown time %q", core.PlainText(text, 40))
		}
		if at.After(newest[""]) {
			newest[""] = at
		}
	}
	return newest, nil
}

// newestWindowsBackup asks for the last success (event 4) in the log of Windows
// Backup, with the program that every Windows has.
func newestWindowsBackup(ctx context.Context) (time.Time, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tool := filepath.Join(cmp.Or(os.Getenv("SystemRoot"), `C:\Windows`), "System32", "wevtutil.exe")
	// #nosec G204 G702 -- a fixed system program with fixed words
	cmd := exec.CommandContext(ctx, tool, "qe", "Microsoft-Windows-Backup", "/q:*[System[(EventID=4)]]", "/c:1", "/rd:true", "/f:xml")
	out, err := cmd.Output()
	if err != nil {
		return time.Time{}, "", fmt.Errorf("the log of Windows Backup could not be read: %w", err)
	}
	return readWindowsBackup(out)
}

func readWindowsBackup(out []byte) (time.Time, string, error) {
	if len(strings.TrimSpace(string(out))) == 0 {
		return time.Time{}, "", errNoBackup
	}
	var event struct {
		System struct {
			EventID int
			Created struct {
				At string `xml:"SystemTime,attr"`
			} `xml:"TimeCreated"`
		}
	}
	// #nosec G709 -- plain fields of a record of Windows
	if err := xml.Unmarshal(out[:min(len(out), windowsBackupMaxLog)], &event); err != nil {
		return time.Time{}, "", fmt.Errorf("the log of Windows Backup could not be read: %w", err)
	}
	at, err := time.Parse(time.RFC3339Nano, event.System.Created.At)
	if err != nil || event.System.EventID != 4 {
		return time.Time{}, "", errors.New("the log of Windows Backup has an unknown form")
	}
	return at, "", nil
}

func (i *Interceptor) reportBackup(f backupFinding) {
	event := ownEvent("backup_checked", f.severity, "backup check")
	event.Details["backup_name"] = f.name
	event.Details["max_age_hours"] = f.maxAge.Hours()
	if !f.last.IsZero() {
		event.Details["last_backup"] = f.last.UTC().Format(time.RFC3339)
	}
	event.ObservationOnly = true // there is nobody to stop
	i.raiseAlert(event, f.severity, f.title, f.text, f.kind)
}
