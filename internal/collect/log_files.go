package collect

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
	unread  int           // files that wait, as of the last look
	waiting []os.FileInfo // the same files
	lost    int           // of them, those that were gone before their turn
	older   map[string]os.FileInfo
}

// skipped counts the files that came and went between read, which was just
// left, and the one that is open now. A name says little: programs that keep
// app.log.1 to app.log.5 use the same five again and again. But whatever was
// written after read was closed is a file that nobody has read.
func (l *logFiles) skipped(read os.FileInfo) int {
	if l.pattern != "" {
		n := l.lost
		l.lost = 0
		return n
	}
	before := l.older
	l.older = olderLogs(l.path)
	n, there, repacked := 0, false, false
	for name, info := range l.older {
		_, known := before[name]
		switch dated := !oneNumber.MatchString(name); {
		case os.SameFile(info, read) || info.ModTime().Equal(read.ModTime()): // gzip keeps the time
			there = true
		case !info.ModTime().After(read.ModTime()) || known && dated: // read earlier, perhaps packed since
		default:
			n++
			repacked = repacked || packed(info.Name())
		}
	}
	// Some programs pack a file with a new time: then it is one of these. If it
	// was deleted, others were too, and this is the least that was missed.
	if !there && repacked {
		n--
	}
	return n
}

var oneNumber = regexp.MustCompile(`\.\d{1,3}$`) // app.log.1, which is another file after each rotation

// olderLogs lists the former files of a log: app.log.1, app.log-20270101 or
// app-2027-01-01T10-00-00.000.log, packed or not. A file and its packed copy
// have one name here.
func olderLogs(path string) map[string]os.FileInfo {
	names := map[string]os.FileInfo{}
	folder, err := listFolder(filepath.Dir(path))
	if err != nil {
		return names
	}
	defer folder.Close()
	all, _ := folder.Readdirnames(10000)
	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	for _, file := range all {
		name := file
		if packed(name) {
			name = strings.TrimSuffix(name, filepath.Ext(name))
		}
		for _, start := range []string{base + ".", base + "-", stem + "-"} {
			if rest, ok := strings.CutPrefix(name, start); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
				info, err := os.Stat(filepath.Join(filepath.Dir(path), file))
				if err != nil {
					continue
				}
				os.SameFile(info, info) // Windows reads the identity now, before a rename
				if other := names[name]; other == nil || info.ModTime().Before(other.ModTime()) {
					names[name] = info
				}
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

func packed(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".gz", ".bz2", ".xz", ".zst", ".zip":
		return true
	}
	return false
}

// matchingLogs lists the files, the oldest first.
func matchingLogs(pattern string) ([]foundLog, error) {
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("log path pattern: %w", err)
	}
	var found []foundLog
	for _, path := range paths {
		if packed(path) {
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
	for _, w := range l.waiting {
		if !slices.ContainsFunc(found, func(f foundLog) bool { return os.SameFile(w, f.info) && f.info.Size() >= w.Size() }) {
			l.lost++
		}
	}
	var next foundLog
	l.unread, l.waiting = 0, nil
	for _, f := range found {
		if f.info.Size() == 0 || os.SameFile(f.info, current) || slices.ContainsFunc(l.done, func(d os.FileInfo) bool { return os.SameFile(d, f.info) }) {
			continue
		}
		l.waiting = append(l.waiting, f.info)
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
	if len(l.waiting) > 0 {
		l.waiting = l.waiting[1:] // the one that is read now
	}
}

// logLookPause is the time between two looks into the folder. Tests shorten it.
var logLookPause = time.Second
