package collect

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// logFiles finds the file to read next. A log_path with *, ? or [ names every
// file of a program that gives each new log its own name, for example one with
// the date. They are read one after the other, the oldest first.
type logFiles struct {
	pattern string // empty when log_path is one file
	path    string // the file to open
	done    []os.FileInfo
	looked  time.Time
	unread  int // files that wait, as of the last look
	older   map[string]bool
}

// skipped counts the files that came and went between the last one and this one.
// Each rotation adds one name, and the first of them is the file that was read.
func (l *logFiles) skipped() int {
	if l.pattern != "" {
		return 0
	}
	before := l.older
	l.older = olderLogs(l.path)
	n := 0
	for name := range l.older {
		if !before[name] {
			n++
		}
	}
	return max(n-1, 0)
}

// olderLogs lists the former files of a log: app.log.1, app.log-20270101 or
// app-2027-01-01T10-00-00.000.log, packed or not.
func olderLogs(path string) map[string]bool {
	names := map[string]bool{}
	folder, err := os.Open(filepath.Dir(path))
	if err != nil {
		return names
	}
	defer folder.Close()
	all, _ := folder.Readdirnames(10000)
	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	for _, name := range all {
		name = strings.TrimSuffix(name, ".gz")
		for _, start := range []string{base + ".", base + "-", stem + "-"} {
			if rest, ok := strings.CutPrefix(name, start); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
				names[name] = true
			}
		}
	}
	return names
}

// openFirst opens the file that is written now. With all, nothing was there
// when the engine started, so every file is new.
func (l *logFiles) openFirst(path string, all bool) (*os.File, error) {
	l.path = path
	if _, err := os.Stat(path); err == nil || !strings.ContainsAny(path, "*?[") {
		l.older = olderLogs(path)
		return openLogFile(path)
	}
	found, err := matchingLogs(path)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	l.pattern = path
	at := 0
	for i, f := range found { // the last one with text
		if !all && (f.info.Size() > 0 || found[at].info.Size() == 0) {
			at = i
		}
	}
	for i, f := range found {
		if i != at && !all && f.info.Size() > 0 {
			l.done = append(l.done, f.info)
		}
	}
	l.path = found[at].path
	return openLogFile(l.path)
}

type foundLog struct {
	path string
	info os.FileInfo
}

// matchingLogs lists the files, the oldest first.
func matchingLogs(pattern string) ([]foundLog, error) {
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("log path pattern: %w", err)
	}
	var found []foundLog
	for _, path := range paths {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".gz", ".bz2", ".xz", ".zst", ".zip":
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		os.SameFile(info, info) // Windows reads the identity now, before a rename
		found = append(found, foundLog{path, info})
	}
	slices.SortStableFunc(found, func(a, b foundLog) int {
		return cmp.Or(a.info.ModTime().Compare(b.info.ModTime()), cmp.Compare(a.path, b.path))
	})
	return found, nil
}

// next describes the file that should be open now. It is the open one until
// another one has text.
func (l *logFiles) next(open *os.File) (os.FileInfo, error) {
	if l.pattern == "" {
		return os.Stat(l.path)
	}
	current, err := open.Stat()
	if err != nil || l.unread == 0 && time.Since(l.looked) < logLookPause {
		return current, err
	}
	l.looked = time.Now()
	found, err := matchingLogs(l.pattern)
	if err != nil {
		return nil, err
	}
	// The number of a deleted file can come back for a new one.
	l.done = slices.DeleteFunc(l.done, func(d os.FileInfo) bool {
		return !slices.ContainsFunc(found, func(f foundLog) bool { return os.SameFile(d, f.info) && f.info.Size() >= d.Size() })
	})
	var next foundLog
	l.unread = 0
	for _, f := range found {
		if f.info.Size() == 0 || os.SameFile(f.info, current) || slices.ContainsFunc(l.done, func(d os.FileInfo) bool { return os.SameFile(d, f.info) }) {
			continue
		}
		if l.unread++; next.info == nil {
			next = f
		}
	}
	if next.info == nil {
		return current, nil
	}
	l.path = next.path
	return next.info, nil
}

// passed reports that the program already writes a later file, so that nothing
// more comes into this one.
func (l *logFiles) passed() bool { return l.unread > 1 }

// left remembers a file that was read to its end.
func (l *logFiles) left(info os.FileInfo) {
	if l.pattern != "" && info != nil && info.Size() > 0 {
		os.SameFile(info, info)
		l.done = append(l.done, info)
	}
	l.unread, l.looked = 0, time.Time{}
}

// logLookPause is the time between two looks into the folder. Tests shorten it.
var logLookPause = time.Second
