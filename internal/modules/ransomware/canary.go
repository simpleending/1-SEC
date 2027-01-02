package ransomware

// Opt-in canary files. The module creates decoy files in configured folders and
// polls them. It only ever writes files it creates itself (O_EXCL, random name),
// leaves a touched canary in place as evidence, and records what it deployed so
// that tampering while the engine was stopped is still reported.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	defaultCanaryState   = "./data/ransomware-canaries.json"
	defaultCanarySeconds = 5
	maxCanaryDirs        = 64
	maxCanaryRedeploys   = 10 // per folder per run, so a looping writer cannot fill a disk
	maxCanaryStateBytes  = 1 << 20
	maxCanaryChanges     = 20 // shown in the status

	// A program changes one decoy after the other, and its name comes only when
	// it has finished a file. So what has no name yet waits this long.
	canaryHold = 2 * time.Second
)

// Ransomware tends to walk a folder in name order, so one canary sorts early and
// one late.
var canaryPrefixes = []string{"!_accounts_backup_", "~zz_payroll_archive_"}

type canaryFile struct {
	Path   string `json:"path"`
	Dir    string `json:"dir"`
	Prefix string `json:"prefix"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type canaryMonitor struct {
	ctx       context.Context
	mu        sync.Mutex
	dirs      []string
	stateFile string
	interval  time.Duration
	files     []canaryFile
	redeploys map[string]int
	unopened  map[string]int       // failed opens in a row; another program may hold the file for a moment
	away      map[string]string    // folders that hold no watched decoys right now, and why
	reported  map[string]bool      // reported, but not replaced yet
	held      map[string]time.Time // changed just now; told when the program is known, or after hold
	mentioned map[string]bool      // held, but an alert has named the file already
	hold      time.Duration
	changed   []string // the last changes
	triggered int64
	failures  int64
	seen      map[string]*core.ProcessRun // which program changed a decoy, by its name
	several   map[string]bool             // decoys that more than one program changed
	named     map[string]bool             // folders where the system tells the program
	look      chan struct{}               // a decoy changed just now
	unlisten  context.CancelFunc          // ends the reports that run now
	run       func(func())
	report    func(together []canaryFinding) bool // false when an earlier alert has said it
	warn      func(msg string, err error)
}

// CanaryStatus is what the module currently has deployed.
type CanaryStatus struct {
	Enabled   bool
	Deployed  int
	Triggered int64
	Failures  int64
	Named     bool   // the system says which program changes a decoy
	Stop      string // off, no_rule, dry_run or on
	Paths     []string
	Away      []string `json:",omitempty"` // folders without watched decoys now, and why
	Changed   []string `json:",omitempty"` // the last changes, also those that had no alert of their own
}

func (i *Interceptor) CanaryStatus() CanaryStatus {
	m := i.canaries
	if m == nil {
		return CanaryStatus{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	status := CanaryStatus{Enabled: true, Deployed: len(m.files), Triggered: m.triggered, Failures: m.failures, Named: len(m.named) > 0}
	for _, names := range m.named {
		status.Named = status.Named && names
	}
	status.Stop = stopMode(i.cfg, i.stopProgram)
	status.Changed = append(status.Changed, m.changed...)
	status.Away = m.absent()
	for _, f := range m.files {
		status.Paths = append(status.Paths, f.Path)
	}
	return status
}

// absent lists the folders without watched decoys. The caller holds the lock.
func (m *canaryMonitor) absent() (list []string) {
	for _, dir := range m.dirs {
		if why, away := m.away[dir]; away {
			list = append(list, dir+" ("+why+")")
		}
	}
	return list
}

// startCanaries deploys and begins watching. With no configured folders it only
// removes canaries left by an earlier configuration.
func (i *Interceptor) startCanaries(ctx context.Context, settings map[string]interface{}) error {
	i.canaries = nil
	dirs, err := folderList(settings, "canary_dirs")
	if err != nil {
		return err
	}
	stateFile := defaultCanaryState
	if value, ok := settings["canary_state_file"].(string); ok && value != "" {
		stateFile = value
	}
	previous, err := loadCanaryState(stateFile)
	if err != nil {
		return err
	}
	if len(dirs) == 0 && len(previous) == 0 {
		return nil
	}
	m := &canaryMonitor{
		ctx:       ctx,
		dirs:      dirs,
		stateFile: stateFile,
		interval:  time.Duration(getIntSetting(settings, "canary_check_seconds", defaultCanarySeconds)) * time.Second,
		redeploys: map[string]int{},
		unopened:  map[string]int{},
		away:      map[string]string{},
		reported:  map[string]bool{},
		seen:      map[string]*core.ProcessRun{},
		several:   map[string]bool{},
		named:     map[string]bool{},
		look:      make(chan struct{}, 1),
		held:      map[string]time.Time{},
		mentioned: map[string]bool{},
		hold:      canaryHold,
		run:       i.background,
		report:    i.reportCanary,
		warn:      func(msg string, err error) { i.logger.Warn().Err(err).Msg(msg) },
	}
	if m.interval < time.Second || m.interval > time.Hour {
		return errors.New("canary_check_seconds must be from 1 to 3600")
	}
	i.canaries = m
	if err := m.deploy(previous); err != nil {
		i.canaries = nil
		return err
	}
	if len(dirs) == 0 {
		i.canaries = nil
		return nil
	}
	i.logger.Info().Int("folders", len(dirs)).Int("canaries", len(m.files)).Msg("ransomware canaries deployed")
	m.listen(ctx, m.present())
	m.run(func() { m.watch(ctx) })
	return nil
}

func (m *canaryMonitor) deploy(previous []canaryFile) error {
	var found []canaryFinding
	defer m.send(&found) // runs after the unlock below
	m.mu.Lock()
	defer m.mu.Unlock()
	configured := map[string]bool{}
	for _, dir := range m.dirs {
		configured[dir] = true
		if why := folderAway(dir); why != "" {
			m.away[dir] = why
		}
	}
	for _, file := range previous {
		if m.away[file.Dir] != "" || !configured[file.Dir] && folderAway(file.Dir) != "" {
			m.files = append(m.files, file) // that the disk is away says nothing about the file
			continue
		}
		change := inspectCanary(file)
		for try := 0; change == canaryUnreadable && try < 5; try++ {
			time.Sleep(300 * time.Millisecond)
			change = inspectCanary(file)
		}
		switch {
		case !configured[file.Dir]:
			if change == "" {
				if err := os.Remove(file.Path); err != nil {
					m.failures++
					m.warn("could not remove a retired canary", err)
					m.files = append(m.files, file) // keep the record and retry next start
				}
			}
		case change != "":
			m.triggered++
			found = append(found, m.note(file, change+" while monitoring was stopped", nil))
		default:
			m.files = append(m.files, file)
		}
	}
	for _, dir := range m.dirs {
		if m.away[dir] != "" {
			continue
		}
		if err := m.fill(dir); err != nil {
			return err
		}
	}
	return saveCanaryState(m.stateFile, m.files)
}

// fill creates the decoys that a folder lacks. A folder that takes none counts
// as away. The error is about the record. The caller holds the lock.
func (m *canaryMonitor) fill(dir string) error {
	for _, prefix := range canaryPrefixes {
		if slices.ContainsFunc(m.files, func(f canaryFile) bool { return f.Dir == dir && f.Prefix == prefix }) {
			continue
		}
		file, err := createCanary(dir, prefix)
		if err != nil {
			m.away[dir] = "no decoy file can be created there: " + plainCause(err)
			return nil
		}
		m.files = append(m.files, file)
		// Saved after every create so a crash cannot orphan an unrecorded file.
		if err := saveCanaryState(m.stateFile, m.files); err != nil {
			_ = os.Remove(file.Path)
			return err
		}
	}
	delete(m.away, dir)
	return nil
}

func (m *canaryMonitor) present() []string {
	return slices.DeleteFunc(slices.Clone(m.dirs), func(dir string) bool { return m.away[dir] != "" })
}

// returned says if a folder can be used again. The caller holds the lock.
func (m *canaryMonitor) returned() (back bool) {
	for _, dir := range m.dirs {
		if m.away[dir] == "" {
			continue
		}
		if why := folderAway(dir); why != "" {
			m.away[dir] = why
			continue
		}
		if err := m.fill(dir); err != nil {
			m.failures++
			m.warn("could not save canary state", err)
		} else if m.away[dir] == "" {
			back = true
		}
	}
	return back
}

type canaryFinding struct {
	file    canaryFile
	change  string
	by      *core.ProcessRun
	several bool            // more than one program changed it, so none can be blamed
	also    []canaryFinding // changed at the same time, by a program that is not known yet
}

// listen asks the system to report changes at once, together with the program
// where it can. The regular check stays as the safety net. It takes the place of
// the reports that ran before, or each return of a folder would leave some behind.
func (m *canaryMonitor) listen(ctx context.Context, dirs []string) {
	if len(dirs) == 0 {
		return
	}
	if m.unlisten != nil {
		m.unlisten()
	}
	ctx, m.unlisten = context.WithCancel(ctx)
	real := make([]string, len(dirs))
	for n, dir := range dirs {
		real[n] = dir
		if path, err := filepath.EvalSymlinks(dir); err == nil {
			real[n] = path
		}
	}
	watchFolders(ctx, real, nil, false, noticeHandler{
		run: m.run,
		change: func(c docChange) {
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, file := range m.files {
				name := filepath.Base(file.Path) // it is random, so it is the only one
				if filepath.Base(c.path) != name && filepath.Base(c.old) != name {
					continue
				}
				if before := m.seen[name]; before != nil && c.run != nil && runKey(before) != runKey(c.run) {
					m.several[name] = true
				} else if c.run != nil && len(m.seen) < 1000 {
					m.seen[name] = c.run
				}
				select {
				case m.look <- struct{}{}:
				default:
				}
				return
			}
		},
		gap: func() {},
		state: func(folder string, _, names bool, _ string) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.named[folder] = names
		},
	})
}

// note keeps a change for the status.
func (m *canaryMonitor) note(file canaryFile, change string, by *core.ProcessRun) canaryFinding {
	m.triggered++
	m.changed = append(m.changed, file.Path+" was "+change)
	m.changed = m.changed[max(0, len(m.changed)-maxCanaryChanges):]
	return canaryFinding{file: file, change: change, by: by, several: m.several[filepath.Base(file.Path)]}
}

// send reports what one program changed together.
func (m *canaryMonitor) send(found *[]canaryFinding) {
	for rest := *found; len(rest) > 0; {
		var together, others []canaryFinding
		for _, f := range rest {
			if f.by == nil && rest[0].by == nil || f.by != nil && rest[0].by != nil && f.by.PID == rest[0].by.PID && f.by.Start == rest[0].by.Start {
				together = append(together, f)
			} else {
				others = append(others, f)
			}
		}
		if told := m.report(together); told {
			m.mu.Lock()
			for _, f := range together[0].also {
				m.mentioned[f.file.Path] = true
			}
			m.mu.Unlock()
		}
		rest = others
	}
}

func createCanary(dir, prefix string) (canaryFile, error) {
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return canaryFile{}, err
	}
	token := hex.EncodeToString(random[:])
	content := []byte("Account reference export\r\nrecord_id,reference,status\r\n")
	for n := 1; n <= 40; n++ {
		content = fmt.Appendf(content, "%04d,%s-%04d,archived\r\n", n, token[:8], n)
	}
	path := filepath.Join(dir, prefix+token[:10]+".csv")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return canaryFile{}, err
	}
	_, err = f.Write(content)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return canaryFile{}, err
	}
	sum := sha256.Sum256(content)
	return canaryFile{Path: path, Dir: dir, Prefix: prefix, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}, nil
}

const canaryUnreadable = "made unreadable"

// inspectCanary returns "" for an untouched canary, otherwise what happened.
func inspectCanary(file canaryFile) string {
	info, err := os.Lstat(file.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "deleted or renamed"
	case err != nil:
		return canaryUnreadable
	case !info.Mode().IsRegular():
		return "replaced by a link or special file"
	case info.Size() != file.Size:
		return "modified"
	}
	f, err := os.Open(file.Path)
	if err != nil {
		return canaryUnreadable
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, file.Size+1)); err != nil {
		return canaryUnreadable
	}
	if hex.EncodeToString(hash.Sum(nil)) != file.SHA256 {
		return "modified"
	}
	return ""
}

// scan checks every canary once and replaces any that were touched.
func (m *canaryMonitor) scan() {
	var found []canaryFinding
	defer m.send(&found) // runs after the unlock below
	var back []string
	defer func() { m.listen(m.ctx, back) }() // the system forgot what was away
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() {
		if m.returned() {
			back = m.present()
		}
	}()
	changed := false
	kept := m.files[:0:0]
	var waiting []canaryFinding
	for _, file := range m.files {
		change := inspectCanary(file)
		if change == "" {
			delete(m.unopened, file.Path)
			delete(m.reported, file.Path)
			delete(m.seen, filepath.Base(file.Path)) // opened, but not changed
			delete(m.several, filepath.Base(file.Path))
			delete(m.held, file.Path)
			delete(m.mentioned, file.Path)
			kept = append(kept, file)
			continue
		}
		if why := folderAway(file.Dir); why != "" {
			// The share or disk is away. That says nothing about the file.
			delete(m.held, file.Path)
			if m.away[file.Dir] == "" {
				m.failures++
				m.warn("a canary folder is not available; its canaries are not watched until it returns", errors.New(why))
			}
			m.away[file.Dir] = why
			kept = append(kept, file)
			continue
		}
		if change == canaryUnreadable {
			if m.unopened[file.Path]++; m.unopened[file.Path] < 4 {
				kept = append(kept, file)
				continue
			}
		}
		by := m.seen[filepath.Base(file.Path)]
		if m.held[file.Path].IsZero() {
			m.held[file.Path] = time.Now()
		}
		if by == nil && !m.reported[file.Path] && time.Since(m.held[file.Path]) < m.hold {
			waiting = append(waiting, canaryFinding{file: file, change: change})
			kept = append(kept, file)
			continue
		}
		changed = true
		if !m.reported[file.Path] {
			f := m.note(file, change, by)
			if by != nil || !m.mentioned[file.Path] {
				found = append(found, f)
			}
		}
		delete(m.held, file.Path)
		delete(m.mentioned, file.Path)
		if m.redeploys[file.Dir] >= maxCanaryRedeploys {
			m.warn("canary replacement limit reached; this folder has one canary fewer until restart", nil)
			continue
		}
		replacement, err := createCanary(file.Dir, file.Prefix)
		if err != nil {
			if !m.reported[file.Path] {
				m.failures++
				m.warn("could not replace a canary; trying again", err)
			}
			m.reported[file.Path] = true
			kept = append(kept, file)
			continue
		}
		m.redeploys[file.Dir]++
		delete(m.reported, file.Path)
		delete(m.unopened, file.Path)
		delete(m.seen, filepath.Base(file.Path))
		delete(m.several, filepath.Base(file.Path))
		kept = append(kept, replacement)
	}
	m.files = kept
	if len(found) > 0 { // the alert goes out now, so it names these too
		for _, f := range waiting {
			if !m.mentioned[f.file.Path] {
				found[0].also = append(found[0].also, f)
			}
		}
	}
	if changed {
		if err := saveCanaryState(m.stateFile, m.files); err != nil {
			m.failures++
			m.warn("could not save canary state", err)
		}
	}
}

func (m *canaryMonitor) watch(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		var again <-chan time.Time
		m.mu.Lock()
		if len(m.held) > 0 {
			again = time.After(max(m.hold/4, 50*time.Millisecond))
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-m.look:
		case <-again:
		}
		if ctx.Err() == nil {
			m.scan()
		}
	}
}

func loadCanaryState(path string) ([]canaryFile, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open canary state: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCanaryStateBytes))
	if err != nil {
		return nil, fmt.Errorf("read canary state: %w", err)
	}
	var files []canaryFile
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("canary state %s is damaged: %w", path, err)
	}
	return files, nil
}

func saveCanaryState(path string, files []canaryFile) error {
	data, err := json.MarshalIndent(files, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create canary state folder: %w", err)
	}
	if err := core.WritePrivateFile(path, data); err != nil {
		return fmt.Errorf("write canary state: %w", err)
	}
	return nil
}

// decoyNews is true once for each program, and once more when the proof comes
// only later and the program may be stopped for it.
func (i *Interceptor) decoyNews(by *core.ProcessRun, proof bool) bool {
	who := fmt.Sprintf("decoy %d %d", by.PID, by.Start)
	first := i.told.Add(who, "told")
	return proof && i.told.Add(who+" proof", "told") && (first || i.stopProgram) || !proof && first
}

// reportCanary raises one alert about the decoys that one program changed.
func (i *Interceptor) reportCanary(together []canaryFinding) bool {
	first := together[0]
	sign := decoySign{by: first.by}
	var also []string
	for n, f := range together {
		encrypted := encryptedDecoy(f.file.Path) && !f.several
		s := decoySign{by: f.by, proof: f.by != nil && encrypted, tell: true}
		if i.documents != nil {
			s = i.documents.decoyTouched(f.file.Path, f.by, encrypted)
		}
		sign = decoySign{cmp.Or(sign.by, s.by), max(sign.lost, s.lost), sign.proof || s.proof, sign.tell || s.tell}
		if n > 0 {
			also = append(also, f.file.Path+" was "+f.change)
		}
		for _, other := range f.also {
			also = append(also, other.file.Path+" was "+other.change)
		}
	}
	if !sign.tell {
		return false // the alert about the files in this folder has said it
	}
	by, lost := sign.by, sign.lost
	if by != nil && !i.decoyNews(by, sign.proof) {
		i.logger.Warn().Str("canary", first.file.Path).Str("change", first.change).Uint32("process_id", by.PID).Msg("the program of the last canary alert changed another canary")
		return false // the status shows it too
	}
	event := ownEvent("canary_triggered", core.SeverityCritical, "canary file "+first.change)
	event.Details["canary_path"] = first.file.Path
	event.Details["change"] = first.change
	text := fmt.Sprintf("Canary file %s was %s. A decoy that nothing legitimate uses was touched, which is a strong sign of ransomware or unauthorized file access.", first.file.Path, first.change)
	if len(also) > 0 {
		event.Details["canaries_changed"] = len(also) + 1
		text += " At the same time: " + strings.Join(also[:min(len(also), 10)], "; ") + "."
		if len(also) > 10 {
			text += fmt.Sprintf(" And %d more.", len(also)-10)
		}
	}
	if lost > 0 {
		text += fmt.Sprintf(" %d other files in the watched folder hold only random data now.", lost)
	}
	if by == nil {
		text += " The system did not say which program it was."
	} else {
		text += fmt.Sprintf(" Program: %s (process %d, %s).", by.Name, by.PID, cmp.Or(by.Path, "file unknown"))
	}
	if i.documents != nil {
		for _, f := range together {
			i.documents.decoyTold(f.file.Path, sign)
		}
	}
	certain := i.stopProgram && sign.proof
	i.raiseAlert(event, core.SeverityCritical, "Canary File Triggered", text, "canary_triggered", func(a *core.Alert) {
		if by != nil {
			a.NameProcess(*by, certain)
		}
	})
	return true
}
