package runtime

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
}

type fileIntegrityScan struct {
	changes []FileChange
	unknown int
	stopped bool
}

// scan serializes hash/baseline ownership. Missing observations are unknown, not
// deletions, when an unreadable root, subtree or file made the scan incomplete.
func (fim *FileIntegrityMonitor) scan(ctx context.Context, seed bool, readHash func(string) (string, error)) fileIntegrityScan {
	fim.mu.Lock()
	defer fim.mu.Unlock()
	if ctx.Err() != nil {
		return fileIntegrityScan{stopped: true}
	}

	current := make(map[string]string)
	unknown := make(map[string]struct{})
	for _, root := range fim.paths {
		root := filepath.Clean(root)
		walkErr := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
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
				unknown[path] = struct{}{}
				return nil
			}
			if info.IsDir() {
				return nil
			}
			hash, err := readHash(path)
			if err != nil {
				unknown[path] = struct{}{}
			} else {
				current[path] = hash
			}
			return nil
		})
		if ctx.Err() != nil {
			// Do not commit a canceled pass or dispatch partial changes on stop.
			return fileIntegrityScan{stopped: true}
		}
		if walkErr != nil {
			unknown[root] = struct{}{}
		}
	}

	result := fileIntegrityScan{unknown: len(unknown)}
	for path, hash := range fim.baseline {
		if _, seen := current[path]; seen {
			continue
		}
		if seed || pathUnderUnknown(path, unknown) {
			current[path] = hash
		} else {
			result.changes = append(result.changes, FileChange{Path: path, Type: "deleted", OldHash: hash})
		}
	}
	if !seed {
		for path, hash := range current {
			switch old, existed := fim.baseline[path]; {
			case !existed:
				result.changes = append(result.changes, FileChange{Path: path, Type: "created", NewHash: hash})
			case old != hash:
				result.changes = append(result.changes, FileChange{Path: path, Type: "modified", OldHash: old, NewHash: hash})
			}
		}
	}

	if ctx.Err() != nil {
		return fileIntegrityScan{stopped: true}
	}
	fim.baseline = current
	return result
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
	return w.fileCoverage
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
