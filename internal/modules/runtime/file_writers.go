package runtime

import (
	"path/filepath"
	"slices"
	"strconv"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	writerMemory      = 15 * time.Minute
	maxWrittenFolders = 3000
)

var (
	// Servers that answer strangers. Node and Java also set up services for their owner.
	openServers    = names(`nginx apache2 httpd lighttpd caddy php-fpm uwsgi gunicorn postgres mysqld mariadbd mongod redis-server valkey-server memcached`)
	packageWriters = names(`dpkg pam-auth-update authselect rpm dnf dnf5 yum apk update-rc.d`)
)

// writerLog remembers which program last wrote a file. Linux tells it through
// the watch of opened files; elsewhere it stays empty.
type writerLog struct {
	seen *lru.Cache[string, notedWriter]
}

type notedWriter struct {
	fileWriter
	at time.Time
}

func newWriterLog() *writerLog {
	seen, _ := lru.New[string, notedWriter](8192) // fails only for a size below one
	return &writerLog{seen}
}

func (l *writerLog) add(o fileOpen, p program) {
	if l == nil || p.entry.name == "" {
		return
	}
	n := notedWriter{at: time.Now(), fileWriter: fileWriter{
		name: cleanProcessText(p.entry.name, maxProcessNameBytes), parent: cleanProcessText(p.parent, maxProcessNameBytes), account: p.detail.uid,
		command:  cleanProcessText(core.RedactCommandLine(p.detail.commandLine), 300),
		server:   openServers[programName(p.entry.name)] || openServers[programName(p.parent)],
		packages: p.known(packageWriters),
	}}
	if n.account != "" {
		n.account = accountName(n.account)
	}
	l.seen.Add(o.path, n)
	if o.inode != 0 { // many programs write a new file and then give it the name
		l.seen.Add(strconv.FormatUint(o.inode, 10), n)
	}
}

// of returns the program that wrote the file, or nil when that is not known.
func (l *writerLog) of(path string) *fileWriter {
	if l == nil {
		return nil
	}
	keys := []string{path}
	if number, _, _ := fileNumber(path); number != 0 {
		keys = []string{strconv.FormatUint(number, 10), path}
	}
	for _, key := range keys {
		if n, ok := l.seen.Get(key); ok && time.Since(n.at) < writerMemory {
			return &n.fileWriter
		}
	}
	return nil
}

// noteWriter is told about each write in a watched folder.
func (w *Watcher) noteWriter(o fileOpen, p program) {
	w.writers.add(o, p)
	if w.starts != nil && w.starts.near(o.path) {
		w.starts.soon()
	}
	if w.fim != nil && w.fim.near(o.path) {
		w.fim.soon()
	}
}

// writtenFolders lists the folders where the writer of a file matters.
func (w *Watcher) writtenFolders() []string {
	var all []string
	if w.starts != nil {
		all = append(all, w.starts.watchedFolders()...)
	}
	if w.fim != nil {
		all = append(all, w.fim.folders()...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	return all[:min(len(all), maxWrittenFolders)]
}

// near is true for a file beside the ones that the watch reads.
func (s *startWatch) near(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.folders[slashDir(path)]
}

// covers is true for a file that the watch reads and reports itself.
func (s *startWatch) covers(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paths[filepath.ToSlash(path)]
}

func (s *startWatch) watchedFolders() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.folders))
	for f := range s.folders {
		out = append(out, f)
	}
	return out
}

func slashDir(path string) string { return filepath.ToSlash(filepath.Dir(path)) }
