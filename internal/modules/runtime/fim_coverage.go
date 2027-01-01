package runtime

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const defaultFIMInterval = 300 * time.Second

// FileIntegrityStatus describes observed file monitoring coverage, not detections.
// A degraded scan preserves previously-known evidence for unreadable paths.
type FileIntegrityStatus struct {
	Polling        string `json:"polling"`
	PollingUnknown int    `json:"polling_unknown"`
	PollingRoots   int    `json:"polling_roots"`
	Realtime       string `json:"realtime"`
	RealtimeRoots  int    `json:"realtime_roots"`
	RealtimeReason string `json:"realtime_reason,omitempty"`

	Files   int        `json:"files"`
	Learned *time.Time `json:"learned_at,omitempty"`
	Saved   bool       `json:"kept_over_restart"`
}

var errPassFull = errors.New("too much new data for one pass")

type fileIntegrityScan struct {
	changes []FileChange
	unknown int
	stopped bool
	unsure  map[string]struct{}
}

// scan serializes hash/baseline ownership. Missing observations are unknown, not
// deletions, when an unreadable root, subtree or file made the scan incomplete.
func (fim *FileIntegrityMonitor) scan(ctx context.Context, seed bool, readHash func(string) (string, error)) fileIntegrityScan {
	fim.mu.Lock()
	defer fim.mu.Unlock()
	if ctx.Err() != nil {
		return fileIntegrityScan{stopped: true}
	}

	current := make(map[string]fileRecord, len(fim.baseline))
	unknown := make(map[string]struct{})
	folders := map[string]bool{}
	fim.textBytes = 0
	for _, r := range fim.baseline {
		for _, line := range r.lines {
			fim.textBytes += len(line) + 16
		}
	}
	learnedNow := map[string]bool{}
	// Anybody who can write to a watched folder can also put huge files there,
	// which take no space on the disk. They must not hold up the pass.
	left := maxReadPass
	readHash = func(full func(string) (string, error)) func(string) (string, error) {
		return func(path string) (string, error) {
			if info, err := os.Stat(path); err == nil && info.Size() > maxReadFile {
				changed, _ := lastChange(path, info)
				return fmt.Sprintf("not read, %d bytes, changed %d", info.Size(), max(changed, info.ModTime().UnixNano())), nil
			} else if err == nil && info.Size() > maxReadAlways {
				if left -= info.Size(); left < 0 {
					return "", errPassFull
				}
			}
			return full(path)
		}
	}(readHash)
	var walked []string
	roots := map[string]string{}
	for _, root := range fim.paths {
		// A folder can have a second name, such as /var on macOS, or a link that
		// each new version of a website moves on. Alerts use the owner's name.
		real := root
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			if target, err := realPath(root); err == nil {
				real = target
			}
		}
		if slices.ContainsFunc(walked, func(w string) bool { return below(real, w) }) {
			learnedNow[root] = true // read already, under another name perhaps
			continue
		}
		rootUnknown := false
		lose := func(path string) {
			unknown[path] = struct{}{}
			rootUnknown = rootUnknown || path == root
		}
		walkErr := filepath.Walk(real, func(at string, info os.FileInfo, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			path := rename(at, real, root)
			if fim.ignored(path) || fim.ignored(at) || at != real && slices.Contains(walked, at) {
				if info != nil && info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if err != nil || info == nil {
				// An explicitly watched, previously known file can disappear
				// conclusively from an accessible parent. A whole missing
				// directory/mount is instead an unobservable root.
				_, knownFile := fim.baseline[root]
				if path == root && knownFile && errors.Is(err, fs.ErrNotExist) {
					if parent, err := os.Stat(filepath.Dir(root)); err == nil && parent.IsDir() {
						return nil
					}
				}
				lose(path)
				return nil
			}
			if info.IsDir() {
				if len(folders) < maxWrittenFolders {
					folders[at] = true
				}
				return nil
			}
			if path == root {
				folders[filepath.Dir(at)] = true
			}
			old, known := fim.baseline[path]
			if r, ok, err := fim.record(path, info, old, known, readHash); err != nil {
				lose(path)
				rootUnknown = rootUnknown || errors.Is(err, errPassFull) // the rest is learned in the next pass
			} else if ok {
				current[path] = r
			}
			return nil
		})
		if ctx.Err() != nil {
			// Do not commit a canceled pass or dispatch partial changes on stop.
			return fileIntegrityScan{stopped: true}
		}
		if walkErr != nil {
			lose(root)
		}
		if !rootUnknown {
			learnedNow[root] = true
			walked = append(walked, real)
			roots[root] = real
		}
	}

	result := fileIntegrityScan{unknown: len(unknown), unsure: unknown}
	for path, old := range fim.baseline {
		if _, seen := current[path]; seen {
			continue
		}
		if seed || pathUnderUnknown(path, unknown) {
			current[path] = old
		} else if fim.ignored(path) {
			fim.dirty = true // the owner leaves it out since the last start
		} else {
			result.changes = append(result.changes, FileChange{Path: path, Type: "deleted", OldHash: old.Hash, Stopped: fim.stopped})
			fim.dirty = true
		}
	}
	for path, now := range current {
		old, existed := fim.baseline[path]
		if !existed {
			fim.dirty = true
			// What a folder holds when it is read for the first time is learned.
			if !seed && fim.learned[fim.rootOf(path)] {
				mode := fs.FileMode(now.Mode)
				result.changes = append(result.changes, FileChange{Path: path, Type: "created", NewHash: now.Hash, Stopped: fim.stopped,
					Powerful: mode&fs.ModeSetuid != 0, Loose: mode&0o002 != 0 && mode&0o111 != 0 && os.PathSeparator == '/'})
			}
			continue
		}
		if old.Changed != now.Changed || old.Written != now.Written || old.Checked != now.Checked {
			fim.dirty = true
		}
		if seed {
			continue
		}
		change := FileChange{Path: path, Type: "modified", OldHash: old.Hash, NewHash: now.Hash, Stopped: fim.stopped}
		describe(&change, old, now)
		if len(change.What) == 0 {
			continue
		}
		if old.Hash == now.Hash && old.Link == now.Link {
			change.Type = "attrib"
		} else {
			change.Twin = fim.twin(path, now.Hash)
		}
		result.changes = append(result.changes, change)
	}
	slices.SortFunc(result.changes, func(a, b FileChange) int { return strings.Compare(a.Path, b.Path) })

	if ctx.Err() != nil {
		return fileIntegrityScan{stopped: true}
	}
	fim.baseline = current
	maps.Copy(fim.learned, learnedNow)
	fim.stopped = false
	fim.seenMu.Lock()
	fim.seenFolders, fim.seenRoots = folders, roots
	fim.seenMu.Unlock()
	return result
}

// below is true for a folder and everything in it, going by the names alone.
func below(path, dir string) bool {
	rest, ok := strings.CutPrefix(path, dir)
	return ok && dir != "" && (rest == "" || os.IsPathSeparator(rest[0]) || os.IsPathSeparator(dir[len(dir)-1]))
}

func rename(path, from, to string) string {
	if from == to || !below(path, from) {
		return path
	}
	return filepath.Join(to, path[len(from):])
}

// watchedName is the name that a pass uses for this file. It is empty for a
// file that no pass reads.
func (fim *FileIntegrityMonitor) watchedName(path string) string {
	fim.seenMu.Lock()
	defer fim.seenMu.Unlock()
	for root, real := range fim.seenRoots {
		if below(path, root) || below(path, real) {
			if name := rename(path, real, root); !fim.ignored(name) && !fim.ignored(path) {
				return name
			}
		}
	}
	return ""
}

// realName is the name that the system uses for this file.
func (fim *FileIntegrityMonitor) realName(path string) string {
	fim.seenMu.Lock()
	defer fim.seenMu.Unlock()
	for root, real := range fim.seenRoots {
		if below(path, root) {
			return rename(path, root, real)
		}
	}
	return path
}

func pathUnderUnknown(path string, unknown map[string]struct{}) bool {
	for len(unknown) != 0 {
		if _, inaccessible := unknown[path]; inaccessible {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
	return false
}

// FileIntegrityStatus returns cached coverage only, without walking files or
// affecting module readiness or enforcement.
func (w *Watcher) FileIntegrityStatus() FileIntegrityStatus {
	w.coverageMu.RLock()
	defer w.coverageMu.RUnlock()
	status := w.fileCoverage
	if w.fim != nil && w.fim.mu.TryRLock() { // a long pass must not hold up the status
		status.Files, status.Saved = len(w.fim.baseline), w.fim.store != nil && w.fim.store.file != ""
		if since := w.fim.since; !since.IsZero() {
			status.Learned = &since
		}
		w.fim.mu.RUnlock()
	}
	return status
}

func (w *Watcher) setPollingCoverage(result fileIntegrityScan) {
	if w.ctx == nil || w.ctx.Err() != nil || result.stopped || len(w.fim.paths) == 0 {
		return
	}
	state := "observed"
	if result.unknown != 0 {
		state = "degraded"
	}
	w.coverageMu.Lock()
	if w.ctx.Err() != nil {
		w.coverageMu.Unlock()
		return
	}
	before := w.fileCoverage.Polling
	w.fileCoverage.Polling = state
	w.fileCoverage.PollingUnknown = result.unknown
	w.coverageMu.Unlock()
	switch {
	case before != state && state == "degraded":
		w.logger.Warn().Int("unknown_entries", result.unknown).Msg("file integrity polling incomplete; keeping last known hashes")
		w.reportFileCoverage("File integrity polling incomplete", fmt.Sprintf("One or more configured paths could not be read (%d unknown entries); existing evidence was retained.", result.unknown), core.SeverityMedium, "polling", state)
	case before == "degraded" && state == "observed":
		w.logger.Info().Msg("file integrity polling coverage restored")
		w.reportFileCoverage("File integrity polling restored", "The configured polling paths were observable in the latest pass.", core.SeverityInfo, "polling", state)
	}
}

// A real-time coverage gap is sticky for this watch lifetime: continuing to
// receive some events does not recover notifications that may have been lost.
func (w *Watcher) setRealtimeCoverage(state, reason string) {
	w.coverageMu.Lock()
	if w.ctx == nil || w.ctx.Err() != nil || w.fileCoverage.Realtime == state && w.gapReasons[reason] ||
		(state == "observed" && w.fileCoverage.Realtime != "starting") {
		w.coverageMu.Unlock()
		return
	}
	w.fileCoverage.Realtime, w.fileCoverage.RealtimeReason = state, reason
	if w.gapReasons == nil {
		w.gapReasons = map[string]bool{}
	}
	w.gapReasons[reason] = true // a different later loss raises its own alert
	w.coverageMu.Unlock()
	if state == "degraded" {
		w.logger.Warn().Str("reason", reason).Msg("real-time file integrity coverage incomplete")
		description, severity := "Some configured watch events could not be observed; full real-time coverage is not verified.", core.SeverityMedium
		if reason == "network_drive_not_watched" {
			description, severity = "A network drive is mounted below a watched folder. Files on that drive are not watched.", core.SeverityLow
		}
		w.reportFileCoverage("Real-time file integrity coverage incomplete", description, severity, "realtime", state)
	}
}

func (w *Watcher) reportFileCoverage(title, description string, severity core.Severity, mode, state string) {
	if w.pipeline == nil {
		return
	}
	event := core.NewSecurityEvent(ModuleName, "file_integrity_coverage", severity, description)
	event.ObservationOnly = true
	alert := core.NewAlert(event, title, description)
	alert.Metadata["monitor_source"] = mode
	alert.Metadata["coverage_state"] = state
	w.pipeline.Process(alert)
}
