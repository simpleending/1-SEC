package runtime

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// ownFiles lists what this engine writes itself. Reporting those writes makes a
// loop: an alert writes a file, and the file raises the next alert.
type ownFiles struct {
	dirs  []string
	files []string
}

// The system journal stores each line the engine logs, so it loops as well.
const volatileJournal = "/run/log/journal"

func findOwnFiles(cfg *core.Config, watched []string) ownFiles {
	var own ownFiles
	for _, dir := range []string{cfg.Bus.DataDir, cfg.Archive.Dir, cfg.Alerts.DeliveryDir, cfg.Alerts.ReviewDir, cfg.Collectors.StateDir, core.LocalKeyFolder()} {
		if dir == "" {
			continue
		}
		full, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		own.addDir(full, watched)
	}
	// Standard output and error may be redirected to a file. Linux only;
	// elsewhere these links do not exist.
	for _, fd := range []string{"1", "2"} {
		if target, err := os.Readlink("/proc/self/fd/" + fd); err == nil && filepath.IsAbs(target) {
			// Only a regular file: links to /dev/null turn services off.
			if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() {
				continue
			}
			own.files = append(own.files, target)
		}
	}
	return own
}

// addDir refuses a folder that contains a watched one. A data folder set to
// /tmp must not silence all of /tmp.
func (o *ownFiles) addDir(dir string, watched []string) {
	for _, root := range watched {
		if full, err := filepath.Abs(root); err == nil && within(full, dir) {
			return
		}
	}
	o.dirs = append(o.dirs, dir)
}

// within reports whether path is dir or lies below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	// One folder can have several names: /run/shm and /dev/shm on Linux, or a link.
	want, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for p := path; ; p = filepath.Dir(p) {
		if info, err := os.Stat(p); err == nil && os.SameFile(info, want) {
			return true
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}

// storeRecord reports a meta.inf of the event store. Its ending is also the one
// of Windows driver setup files, but the store writes plain text there.
func storeRecord(path string) bool {
	if filepath.Base(path) != "meta.inf" || !strings.Contains(filepath.ToSlash(path), "/jetstream/") {
		return false
	}
	runnable, _ := runnableFile(path)
	return !runnable
}

// routine reports whether a change is the engine's own ordinary write. Scripts,
// programs and exploit names are never routine, so these folders hide nothing
// that the watcher would name as suspicious.
func (o ownFiles) routine(change FileChange) bool {
	if !storeRecord(change.Path) && (isSuspiciousFile(change.Path) || classifyRealtimeFileChange(change) != nil) {
		return false
	}
	path := change.Path
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		// The link is the change, wherever it points.
		path = filepath.Dir(path)
	}
	for _, file := range o.files {
		if within(path, file) {
			return true
		}
	}
	for _, dir := range o.dirs {
		if within(path, dir) {
			return true
		}
	}
	slashed := filepath.ToSlash(change.Path)
	return strings.HasPrefix(slashed, volatileJournal+"/") && strings.HasSuffix(slashed, ".journal")
}
