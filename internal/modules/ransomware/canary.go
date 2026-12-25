package ransomware

// Opt-in canary files. The module creates decoy files in configured folders and
// polls them. It only ever writes files it creates itself (O_EXCL, random name),
// leaves a touched canary in place as evidence, and records what it deployed so
// that tampering while the engine was stopped is still reported.

import (
	"bytes"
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
	"sort"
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
	mu        sync.Mutex
	stateFile string
	interval  time.Duration
	files     []canaryFile
	redeploys map[string]int
	unopened  map[string]int  // failed opens in a row; another program may hold the file for a moment
	away      map[string]bool // folders that are missing right now
	reported  map[string]bool // reported, but not replaced yet
	triggered int64
	failures  int64
	report    func(file canaryFile, change string)
	warn      func(msg string, err error)
}

// CanaryStatus is what the module currently has deployed.
type CanaryStatus struct {
	Enabled   bool
	Deployed  int
	Triggered int64
	Failures  int64
	Paths     []string
}

func (i *Interceptor) CanaryStatus() CanaryStatus {
	m := i.canaries
	if m == nil {
		return CanaryStatus{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	status := CanaryStatus{Enabled: true, Deployed: len(m.files), Triggered: m.triggered, Failures: m.failures}
	for _, f := range m.files {
		status.Paths = append(status.Paths, f.Path)
	}
	return status
}

func canaryDirs(settings map[string]interface{}) ([]string, error) {
	raw, set := settings["canary_dirs"]
	if !set || raw == nil {
		return nil, nil
	}
	var values []string
	switch list := raw.(type) {
	case []string:
		values = list
	case []interface{}:
		for _, entry := range list {
			value, ok := entry.(string)
			if !ok {
				return nil, errors.New("canary_dirs entries must be folder paths")
			}
			values = append(values, value)
		}
	default:
		return nil, errors.New("canary_dirs must be a list of folder paths")
	}
	seen := map[string]bool{}
	var dirs []string
	for _, value := range values {
		if !filepath.IsAbs(value) {
			return nil, fmt.Errorf("canary_dirs entry %q must be an absolute path", value)
		}
		dir := filepath.Clean(value)
		if seen[dir] {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("canary_dirs entry %q is not an accessible folder", value)
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	if len(dirs) > maxCanaryDirs {
		return nil, fmt.Errorf("canary_dirs is limited to %d folders", maxCanaryDirs)
	}
	sort.Strings(dirs)
	return dirs, nil
}

// startCanaries deploys and begins watching. With no configured folders it only
// removes canaries left by an earlier configuration.
func (i *Interceptor) startCanaries(ctx context.Context, settings map[string]interface{}) error {
	i.canaries = nil
	dirs, err := canaryDirs(settings)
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
		stateFile: stateFile,
		interval:  time.Duration(getIntSetting(settings, "canary_check_seconds", defaultCanarySeconds)) * time.Second,
		redeploys: map[string]int{},
		unopened:  map[string]int{},
		away:      map[string]bool{},
		reported:  map[string]bool{},
		report:    i.reportCanary,
		warn:      func(msg string, err error) { i.logger.Warn().Err(err).Msg(msg) },
	}
	if m.interval < time.Second || m.interval > time.Hour {
		return errors.New("canary_check_seconds must be from 1 to 3600")
	}
	i.canaries = m
	if err := m.deploy(dirs, previous); err != nil {
		return err
	}
	if len(dirs) == 0 {
		i.canaries = nil
		return nil
	}
	i.logger.Info().Int("folders", len(dirs)).Int("canaries", len(m.files)).Msg("ransomware canaries deployed")
	go m.watch(ctx)
	return nil
}

func (m *canaryMonitor) deploy(dirs []string, previous []canaryFile) error {
	var found []canaryFinding
	defer m.send(&found) // runs after the unlock below
	m.mu.Lock()
	defer m.mu.Unlock()
	configured := map[string]bool{}
	for _, dir := range dirs {
		configured[dir] = true
	}
	have := map[string]bool{} // dir + prefix with an intact canary
	for _, file := range previous {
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
			found = append(found, canaryFinding{file, change + " while monitoring was stopped"})
		default:
			m.files = append(m.files, file)
			have[file.Dir+"\x00"+file.Prefix] = true
		}
	}
	for _, dir := range dirs {
		for _, prefix := range canaryPrefixes {
			if have[dir+"\x00"+prefix] {
				continue
			}
			file, err := createCanary(dir, prefix)
			if err != nil {
				return fmt.Errorf("create canary in %s: %w", dir, err)
			}
			m.files = append(m.files, file)
			// Saved after every create so a crash cannot orphan an unrecorded file.
			if err := saveCanaryState(m.stateFile, m.files); err != nil {
				_ = os.Remove(file.Path)
				return err
			}
		}
	}
	return saveCanaryState(m.stateFile, m.files)
}

type canaryFinding struct {
	file   canaryFile
	change string
}

func (m *canaryMonitor) send(found *[]canaryFinding) {
	for _, f := range *found {
		m.report(f.file, f.change)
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
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	kept := m.files[:0:0]
	for _, file := range m.files {
		change := inspectCanary(file)
		if change == "" {
			delete(m.unopened, file.Path)
			delete(m.reported, file.Path)
			kept = append(kept, file)
			continue
		}
		if info, err := os.Stat(file.Dir); err != nil || !info.IsDir() {
			// The share or disk is away. That says nothing about the file.
			if !m.away[file.Dir] {
				m.away[file.Dir] = true
				m.failures++
				m.warn("a canary folder is not available; its canaries are not watched until it returns", err)
			}
			kept = append(kept, file)
			continue
		}
		delete(m.away, file.Dir)
		if change == canaryUnreadable {
			if m.unopened[file.Path]++; m.unopened[file.Path] < 4 {
				kept = append(kept, file)
				continue
			}
		}
		changed = true
		if !m.reported[file.Path] {
			m.triggered++
			found = append(found, canaryFinding{file, change})
		}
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
		kept = append(kept, replacement)
	}
	m.files = kept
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
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() == nil {
				m.scan()
			}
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

func (i *Interceptor) reportCanary(file canaryFile, change string) {
	event := core.NewSecurityEvent(ModuleName, "canary_triggered", core.SeverityCritical, "canary file "+change)
	event.Details["canary_path"] = file.Path
	event.Details["change"] = change
	if host, err := os.Hostname(); err == nil {
		event.Details["hostname"] = host
	}
	i.raiseAlert(event, core.SeverityCritical,
		"Canary File Triggered",
		fmt.Sprintf("Canary file %s was %s. A decoy that nothing legitimate uses was touched, which is a strong sign of ransomware or unauthorized file access. File polling does not identify the process.",
			file.Path, change),
		"canary_triggered")
}
