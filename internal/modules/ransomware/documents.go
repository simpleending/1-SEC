package ransomware

// An own watch for folders with documents. It notices that files which could be
// read before hold only random bytes now, whoever did it and whatever the new
// name is. Linux names the program for each change. Windows finds it from the
// files it holds open. Where neither works, the folders are compared every few
// seconds.
//
// The watch reads three small blocks of a file and keeps only what kind of
// content that was. It changes nothing.

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxKnownFiles  = 250_000 // 32 bytes each
	maxWaiting     = 16_384
	maxPending     = 16_384
	maxWatchDirs   = 50_000
	burstQuiet     = 10 * time.Minute // an attack is over after this long without a lost file
	olderThan      = time.Hour        // younger files belong to the job that made them
	waitForOld     = 10 * time.Minute
	savedAgain     = 2 * time.Minute // a program that saves can delete the old file first
	minCompare     = 5 * time.Second
	liveRecheck    = 30 * time.Minute
	maxComparedNew = 5000 // changed files read in one comparison
)

// docFile is what is kept about one file. Its name is only kept as a number.
type docFile struct {
	stamp  uint64 // size, times and file number
	since  uint32 // when it came here, in seconds
	goneAt uint32
	dir    uint32 // its folder, also only as a number
	pass   uint16
	root   uint8
	kind   content
}

// docChange is one change in a watched folder.
type docChange struct {
	path, old string // old is the name before a rename, when the system tells
	created   bool
	gone      bool
	listed    bool // found by comparing, so the time of the change is not known
	run       *core.ProcessRun
	due       time.Time
	tries     int
}

type waitingFile struct {
	change docChange
	after  content
	size   int64
	at     time.Time
}

type docRoot struct {
	path     string
	id       fs.FileInfo // which folder this was at the last look
	stop     context.CancelFunc
	live     bool // the system reports changes at once
	names    bool // and which program made them
	away     bool
	problem  string
	scanned  bool
	lastScan time.Duration
	burst    *docBurst
}

// documentWatch follows all chosen folders.
type documentWatch struct {
	ctx context.Context
	run func(func()) // starts something that ends with ctx

	limit  int
	skip   []string
	now    func() time.Time
	report func(docFinding)
	warn   func(string, error)
	search writerSearch
	settle time.Duration  // how long a file must stay unchanged before it is read
	still  time.Duration  // the same when folders are compared
	listen func(*docRoot) // asks the system for the changes in a folder that came back

	mu       sync.Mutex
	seed     maphash.Seed
	roots    []*docRoot
	files    map[uint64]docFile
	waiting  map[uint64]waitingFile
	pass     uint16
	again    chan struct{}
	pending  map[string]docChange
	incoming chan docChange

	notes     map[string]*noteText
	notesTold map[string]time.Time

	overLimit, changes, lostNotices, unreadable, offline, lostFiles, notesRead, alerts uint64
}

// DocumentStatus is what the watch can see and has seen.
type DocumentStatus struct {
	Enabled    bool                   `json:"enabled"`
	Folders    []DocumentFolderStatus `json:"folders,omitempty"`
	Files      int                    `json:"files_known"`
	OverLimit  uint64                 `json:"files_over_limit"`
	Changes    uint64                 `json:"changes_checked"`
	Gaps       uint64                 `json:"loss_signals"`
	Unreadable uint64                 `json:"unreadable"`
	Offline    uint64                 `json:"only_in_the_cloud"`
	LostFiles  uint64                 `json:"files_lost"`
	Notes      uint64                 `json:"ransom_notes"`
	Alerts     uint64                 `json:"alerts"`
	Stop       string                 `json:"stop_program"`
}

// DocumentFolderStatus describes one watched folder.
type DocumentFolderStatus struct {
	Path    string `json:"path"`
	State   string `json:"state"`          // learning, live, compared or unavailable
	Names   string `json:"names_programs"` // always, usually or no
	Problem string `json:"problem,omitempty"`
}

func (w *documentWatch) status() DocumentStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := DocumentStatus{Enabled: true, Files: len(w.files), OverLimit: w.overLimit, Changes: w.changes, Gaps: w.lostNotices,
		Unreadable: w.unreadable, Offline: w.offline, LostFiles: w.lostFiles, Notes: w.notesRead, Alerts: w.alerts}
	for _, r := range w.roots {
		f := DocumentFolderStatus{Path: r.path, State: "compared", Names: "no", Problem: r.problem}
		switch {
		case r.away:
			f.State = "unavailable"
		case !r.scanned:
			f.State = "learning"
		case r.live:
			f.State = "live"
		}
		if r.names {
			f.Names = "always"
		} else if r.live && w.search != nil {
			f.Names = "usually"
		}
		s.Folders = append(s.Folders, f)
	}
	return s
}

// folderList reads a setting that names folders. Whether they can be read is
// another question: a disk can be unplugged, or a share late.
func folderList(settings map[string]any, key string) ([]string, error) {
	raw, set := settings[key]
	if !set || raw == nil {
		return nil, nil
	}
	var values []string
	switch list := raw.(type) {
	case []string:
		values = list
	case []any:
		for _, entry := range list {
			value, ok := entry.(string)
			if !ok {
				return nil, fmt.Errorf("%s entries must be folder paths", key)
			}
			values = append(values, value)
		}
	default:
		return nil, fmt.Errorf("%s must be a list of folder paths", key)
	}
	var dirs []string
	for _, value := range values {
		if !filepath.IsAbs(value) {
			return nil, fmt.Errorf("%s entry %q must be an absolute path", key, value)
		}
		dir := filepath.Clean(value)
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	if len(dirs) > maxCanaryDirs {
		return nil, fmt.Errorf("%s is limited to %d folders", key, maxCanaryDirs)
	}
	slices.Sort(dirs)
	return dirs, nil
}

// folderAway says why a folder cannot be read now, or nothing.
func folderAway(dir string) string {
	info, err := os.Stat(dir) // opening a pipe would wait
	if err == nil && !info.IsDir() {
		return "it is not a folder"
	}
	if err == nil {
		var f *os.File
		if f, err = os.Open(dir); err == nil {
			_, err = f.Readdirnames(1)
			_ = f.Close()
		}
	}
	switch {
	case err == nil, errors.Is(err, io.EOF):
		return ""
	case errors.Is(err, fs.ErrNotExist):
		return "it is not there"
	case errors.Is(err, fs.ErrPermission):
		return "this account may not read it"
	}
	return "it cannot be read: " + plainCause(err)
}

// plainCause leaves out the path, which the reader knows already.
func plainCause(err error) string {
	var inner *fs.PathError
	if errors.As(err, &inner) {
		err = inner.Err
	}
	return core.PlainText(err.Error(), 200)
}

func below(path, dir string) bool {
	if runtime.GOOS == "windows" {
		path, dir = strings.ToLower(path), strings.ToLower(dir)
	}
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// documentSettings reads and checks the settings of the watch.
func documentSettings(settings map[string]any) (roots, skip []string, err error) {
	all, err := folderList(settings, "watch_documents")
	if err != nil {
		return nil, nil, err
	}
	if skip, err = folderList(settings, "watch_documents_skip"); err != nil {
		return nil, nil, err
	}
	if len(skip) > 0 && len(all) == 0 {
		return nil, nil, errors.New("watch_documents_skip needs watch_documents")
	}
	for _, dir := range all {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			real = dir // it is away, and the watch asks again when it comes back
		}
		if tooWide(real) {
			return nil, nil, fmt.Errorf("watch_documents entry %q: choose folders with documents, not a whole disk or a folder of the system", dir)
		}
		// A folder inside another one is watched already.
		if !slices.ContainsFunc(roots, func(r string) bool { return below(real, r) }) {
			roots = append(roots, real)
		}
	}
	return roots, skip, nil
}

// tooWide is true for a whole disk and for folders that hold no real files.
func tooWide(dir string) bool {
	return dir == filepath.Dir(dir) || runtime.GOOS != "windows" && slices.ContainsFunc([]string{"/proc", "/sys", "/dev"}, func(d string) bool { return below(dir, d) })
}

func newDocumentWatch(roots, skip []string, limit int, report func(docFinding)) *documentWatch {
	w := &documentWatch{ctx: context.Background(), run: func(f func()) { go f() }, limit: max(limit, 1), skip: skip, still: time.Second, now: time.Now, report: report, warn: func(string, error) {}, seed: maphash.MakeSeed(),
		files: map[uint64]docFile{}, waiting: map[uint64]waitingFile{}, notes: map[string]*noteText{}, notesTold: map[string]time.Time{}, pending: map[string]docChange{}, again: make(chan struct{}, 1), incoming: make(chan docChange, maxPending)}
	for _, path := range roots {
		w.roots = append(w.roots, &docRoot{path: path})
	}
	return w
}

// start watches until ctx ends.
func (w *documentWatch) start(ctx context.Context) {
	w.ctx = ctx
	w.search = newWriterSearch()
	w.settle = noticeSettle
	var paths []string
	for _, r := range w.roots {
		if r.problem = folderAway(r.path); r.problem != "" {
			r.away = true
			continue
		}
		r.id, _ = os.Stat(r.path)
		paths = append(paths, r.path)
	}
	w.follow(ctx, paths)
	w.listen = func(r *docRoot) {
		if r.stop != nil {
			r.stop()
		}
		var own context.Context
		own, r.stop = context.WithCancel(ctx)
		w.follow(own, []string{r.path})
	}
	w.run(func() { w.work(ctx) })
	w.run(func() { w.scanLoop(ctx) })
}

// follow asks the system to report the changes in some folders.
func (w *documentWatch) follow(ctx context.Context, paths []string) {
	if len(paths) == 0 {
		return
	}
	watchFolders(ctx, paths, w.skip, true, noticeHandler{
		run:    w.run,
		change: w.offer,
		gap:    w.gap,
		state: func(path string, live, names bool, problem string) {
			w.mu.Lock()
			defer w.mu.Unlock()
			for _, r := range w.roots {
				if r.path == path {
					r.live, r.names, r.problem = live, names, problem
				}
			}
		},
	})
}

// offer never waits, so a flood of changes cannot stop the reader of the system.
func (w *documentWatch) offer(c docChange) {
	select {
	case w.incoming <- c:
	default:
		w.gap()
	}
}

// gap means that changes were missed. The folders are compared again.
func (w *documentWatch) gap() {
	w.mu.Lock()
	w.lostNotices++
	w.mu.Unlock()
	select {
	case w.again <- struct{}{}:
	default:
	}
}

func (w *documentWatch) work(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for n := 0; ; {
		select {
		case <-ctx.Done():
			return
		case c := <-w.incoming:
			w.take(c)
		case <-ticker.C:
			w.flush()
			if w.search != nil && n%100 == 0 {
				w.search.glance()
			}
			if n++; n%10 == 0 {
				w.tidy()
			}
		}
	}
}

// take handles a change now, or later when the program may still be writing.
func (w *documentWatch) take(c docChange) {
	if c.gone || w.settle == 0 {
		delete(w.pending, c.path)
		if !w.handle(c) && len(w.pending) < maxPending {
			c.tries, c.due = 1, time.Now().Add(500*time.Millisecond)
			w.pending[c.path] = c
		}
		return
	}
	if before, ok := w.pending[c.path]; ok {
		c.created = c.created || before.created
		if c.old == "" {
			c.old = before.old
		}
	}
	if before, ok := w.pending[c.old]; ok && c.old != "" {
		c.created = before.created
		if before.old != "" {
			c.old = before.old
		}
		delete(w.pending, before.path)
	}
	if len(w.pending) >= maxPending {
		w.gap()
		return
	}
	c.due = time.Now().Add(w.settle)
	w.pending[c.path] = c
}

func (w *documentWatch) flush() {
	now := time.Now()
	for path, c := range w.pending {
		if now.Before(c.due) {
			continue
		}
		delete(w.pending, path)
		if w.handle(c) || c.tries >= 20 {
			continue
		}
		c.tries++ // another program does not let anybody read it yet
		c.due = now.Add(500 * time.Millisecond)
		w.pending[path] = c
	}
}

func (w *documentWatch) key(path string) uint64 {
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return maphash.String(w.seed, path)
}

func (w *documentWatch) dirKey(path string) uint32 {
	return uint32(w.key(filepath.Dir(path))) // #nosec G115 -- half of a number made by chance is enough
}

func (w *documentWatch) rootOf(path string) (int, *docRoot) {
	for n, r := range w.roots {
		if below(path, r.path) {
			return n, r
		}
	}
	return 0, nil
}

func (w *documentWatch) skipped(path string) bool {
	return slices.ContainsFunc(w.skip, func(dir string) bool { return below(path, dir) })
}

func (w *documentWatch) seconds(t time.Time) uint32 {
	return uint32(min(max(t.Unix(), 0), 1<<32-1)) // #nosec G115 -- kept in range
}

// handle judges one change. It is false when the file could not be read yet.
func (w *documentWatch) handle(c docChange) bool {
	w.mu.Lock()
	n, root := w.rootOf(c.path)
	w.mu.Unlock()
	if root == nil || w.skipped(c.path) {
		return true
	}
	info, err := os.Lstat(c.path)
	if err != nil && (c.gone || errors.Is(err, fs.ErrNotExist)) {
		w.removed(root, c)
		return true
	}
	if err != nil || !info.Mode().IsRegular() {
		return true
	}
	facts := factsOf(info)
	key := w.key(c.path)
	w.mu.Lock()
	known, have := w.files[key]
	w.mu.Unlock()
	if have && known.goneAt == 0 && known.stamp == facts.stamp && c.old == "" {
		return true
	}
	var kind content
	switch {
	case facts.offline: // reading would download it
		w.count(&w.offline)
	case c.created && w.settle == 0 && info.Size() == 0:
		// Just made. The notice about the finished file comes next.
	default:
		if kind, err = readSample(c.path, info.Size()); err != nil {
			if c.tries >= 20 || c.listed {
				w.count(&w.unreadable)
			}
			return false
		}
	}
	w.judge(n, c, facts, kind, info.Size())
	if !facts.offline && w.isNew(key) {
		if text := readNote(c.path, info.Size()); text != "" {
			w.send(w.noteFound(root, c, text))
		}
	}
	return true
}

// isNew reports a file that came within the last minutes. A file beyond the
// limit is not known, so it counts as new.
func (w *documentWatch) isNew(key uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, ok := w.files[key]
	return !ok || w.now().Sub(time.Unix(int64(f.since), 0)) < burstQuiet
}

func (w *documentWatch) count(n *uint64) {
	w.mu.Lock()
	*n++
	w.mu.Unlock()
}

func readSample(path string, size int64) (content, error) {
	f, err := openSample(path)
	if err != nil {
		return contentUnknown, err
	}
	defer f.Close()
	return sampleFile(f, size)
}

// judge compares what a file holds now with what it held before.
func (w *documentWatch) judge(n int, c docChange, facts fileFacts, kind content, size int64) {
	now, root, key := w.now(), w.roots[n], w.key(c.path)
	w.mu.Lock()
	w.changes++
	before, have := w.files[key]
	since := before.since
	switch {
	case have && before.goneAt != 0 && now.Sub(time.Unix(int64(before.goneAt), 0)) > savedAgain, !have && !c.listed:
		since = w.seconds(now) // a new file, also when it has the name of a deleted one
	case !have:
		since = w.seconds(facts.born)
	}
	from, moved := w.files[w.key(c.old)]
	if moved && c.old != "" {
		oldKey := w.key(c.old)
		delete(w.files, oldKey)
		if next, ok := w.waiting[oldKey]; ok {
			delete(w.waiting, oldKey)
			w.waiting[key] = next
		}
		if before.kind.readable() { // it took the place of that file, as when a program saves
			since = min(since, from.since)
		} else {
			before, have, since = from, true, from.since
		}
	}
	if kind == contentUnknown && have && size > 0 {
		kind = before.kind // could not be judged, so nothing new is known
	}
	if kind == contentRandom && before.kind == contentLost {
		kind = contentLost
		if b := root.burst; b != nil && moved {
			bump(b.endings, strings.ToLower(pathExtension(c.path)))
		}
	}
	w.remember(key, docFile{stamp: facts.stamp, since: since, dir: w.dirKey(c.path), root: uint8(n), pass: w.pass, kind: kind}) // #nosec G115 -- at most 64 folders
	var found []docFinding
	if kind == contentRandom || kind == contentEncrypted {
		switch {
		case have && before.kind.readable():
			if now.Sub(time.Unix(int64(before.since), 0)) >= olderThan {
				found = w.lose(root, c, before.kind, kind, size, now)
			}
		case !have && !c.created && !c.listed && readableEndings[strings.ToLower(pathExtension(c.path))]:
			// Not read before, but a document with this name does not look like this.
			found = w.lose(root, c, contentKnown, kind, size, now)
		case before.kind == contentUnknown || !have:
			found = w.replaces(root, c, kind, size, now)
		}
	}
	if kind.readable() && (from.kind.readable() || !have) {
		w.onlyRenamed(root, c, from, now)
	}
	w.mu.Unlock()
	w.send(found)
}

// onlyRenamed counts files that got a strange ending and can still be read.
// Some ransomware renames first. Whether that is all is clear a little later.
func (w *documentWatch) onlyRenamed(root *docRoot, c docChange, from docFile, now time.Time) {
	ending := strings.ToLower(pathExtension(c.path))
	if !strangeEnding(ending) && !isRansomwareExtension(c.path) {
		return
	}
	old := c.old
	if from.kind == contentUnknown || strings.ToLower(pathExtension(old)) == ending {
		if old = ""; c.old != "" {
			return
		}
		for _, name := range w.oldNames(c.path) {
			if f, ok := w.files[w.key(name)]; ok && f.kind.readable() {
				if _, err := os.Lstat(name); err != nil {
					old = name
				}
				break
			}
		}
	}
	if old == "" {
		return
	}
	b := w.burst(root, now)
	if b.strange[ending] == nil && len(b.strange) < 64 {
		b.strange[ending] = map[string]int{}
	}
	if kinds := b.strange[ending]; kinds != nil {
		bump(kinds, strings.ToLower(pathExtension(old)))
	}
	b.note(c.path)
}

func (w *documentWatch) send(found []docFinding) {
	for _, f := range found {
		w.report(f)
	}
}

func (w *documentWatch) remember(key uint64, f docFile) {
	if _, ok := w.files[key]; !ok && len(w.files) >= maxKnownFiles {
		w.overLimit++
		return
	}
	w.files[key] = f
}

// replaces looks for the readable file that a new random one stands for, such
// as report.docx for report.docx.k7x2q.
func (w *documentWatch) replaces(root *docRoot, c docChange, kind content, size int64, now time.Time) []docFinding {
	ending := strings.ToLower(pathExtension(c.path))
	for _, old := range w.oldNames(c.path) {
		key := w.key(old)
		f, ok := w.files[key]
		if !ok || !f.kind.readable() || now.Sub(time.Unix(int64(f.since), 0)) < olderThan {
			continue
		}
		if f.goneAt == 0 {
			if _, err := os.Lstat(old); err == nil {
				if len(w.waiting) < maxWaiting {
					w.waiting[key] = waitingFile{change: docChange{path: c.path, old: old, run: c.run}, after: kind, size: size, at: now}
				}
				return nil
			}
		}
		delete(w.files, key)
		c.old = old
		return w.lose(root, c, f.kind, kind, size, now)
	}
	if kind == contentRandom && (ending == "" || strangeEnding(ending) || isRansomwareExtension(c.path)) {
		b := w.burst(root, now)
		if now.Sub(b.looseSince) > burstQuiet {
			b.loose, b.looseSince, b.replaced, b.swaps = map[string]int{}, now, 0, map[uint32]folderSwap{}
		}
		if len(b.loose) < 1000 || b.loose[ending] > 0 {
			b.loose[ending]++
		}
		b.swap(w.dirKey(c.path), 1, 0)
		b.note(c.path)
		return w.evaluate(root, now)
	}
	return nil
}

// oldNames lists the names that the file may have had: without what was added,
// or with another ending.
func (w *documentWatch) oldNames(path string) (names []string) {
	dir := path[:len(path)-len(fileName(path))]
	name := fileName(path)
	for range 6 { // report.docx.id[1E8].[a@b.c].eking
		dot := strings.LastIndexByte(name, '.')
		if dot <= 0 {
			break
		}
		name = name[:dot]
		names = append(names, dir+name)
	}
	if len(names) > 0 {
		for ending := range readableEndings {
			names = append(names, names[0]+ending)
		}
	}
	return names
}

func (w *documentWatch) removed(root *docRoot, c docChange) {
	now, key := w.now(), w.key(c.path)
	w.mu.Lock()
	found := w.removedKey(root, key, now)
	w.mu.Unlock()
	w.send(found)
}

func (w *documentWatch) removedKey(root *docRoot, key uint64, now time.Time) []docFinding {
	f, ok := w.files[key]
	if !ok || f.goneAt != 0 {
		return nil
	}
	if f.kind == contentLost {
		delete(w.files, key)
		if _, copied := w.waiting[key]; !copied && root.burst != nil {
			root.burst.erased++
		}
		delete(w.waiting, key)
		return w.evaluate(root, now)
	}
	f.goneAt = max(w.seconds(now), 1)
	w.files[key] = f
	if !f.kind.readable() || now.Sub(time.Unix(int64(f.since), 0)) < olderThan {
		return nil
	}
	if next, ok := w.waiting[key]; ok {
		delete(w.waiting, key)
		delete(w.files, key)
		return w.lose(root, next.change, f.kind, next.after, next.size, now)
	}
	if b := root.burst; b != nil && now.Sub(b.looseSince) <= burstQuiet {
		b.swap(f.dir, 0, 1)
		return w.evaluate(root, now)
	}
	return nil
}

// tidy forgets deleted files and ends attacks that are over.
func (w *documentWatch) tidy() {
	now := w.now()
	var found []docFinding
	w.mu.Lock()
	for key, f := range w.waiting {
		if now.Sub(f.at) > waitForOld {
			delete(w.waiting, key)
		}
	}
	for _, r := range w.roots {
		if b := r.burst; b != nil {
			found = append(found, w.evaluate(r, now)...)
			if now.Sub(b.last) >= burstQuiet {
				r.burst = nil
			}
		}
	}
	if limit := w.seconds(now.Add(-waitForOld)); now.Unix()%60 == 0 {
		for key, f := range w.files {
			if f.goneAt != 0 && f.goneAt < limit {
				delete(w.files, key)
			}
		}
	}
	w.mu.Unlock()
	w.send(found)
}

// scanLoop learns the folders first. After that it compares them when the
// system does not report changes, or when some reports were lost.
func (w *documentWatch) scanLoop(ctx context.Context) {
	missed := false
	var everything time.Time
	for round := 0; ; round++ {
		began := time.Now()
		all := missed || round < 2 || began.Sub(everything) >= liveRecheck
		if all {
			everything = began
		}
		for n, root := range w.roots {
			if !w.present(root) {
				continue
			}
			w.mu.Lock()
			scanned, live := root.scanned, root.live
			w.mu.Unlock()
			if all || !scanned || !live {
				w.scan(ctx, n, !scanned)
			}
			if ctx.Err() != nil {
				return
			}
		}
		missed = false
		took := time.Since(began)
		timer := time.NewTimer(max(minCompare, 9*took)) // at most a tenth of the time of one processor
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-w.again:
			missed = true
			timer.Stop()
			select { // a flood must not turn this into a busy loop
			case <-ctx.Done():
				return
			case <-time.After(max(time.Second, 4*took)):
			}
		}
	}
}

// present looks whether a folder can be read now. The system reports nothing
// more about a disk or share that was away, so it is asked again then.
func (w *documentWatch) present(root *docRoot) bool {
	why := folderAway(root.path)
	path := root.path
	if real, err := filepath.EvalSymlinks(path); err == nil && root.id == nil {
		path = real
	}
	if why == "" && tooWide(path) {
		why = "it leads to a whole disk or a folder of the system"
	}
	if why != "" {
		w.mu.Lock()
		tell := !root.away
		root.away, root.live, root.problem = true, false, why // that says nothing about the files
		w.mu.Unlock()
		if tell {
			w.warn("a watched document folder is not available", errors.New(why))
		}
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	w.mu.Lock()
	before := root.id
	back := root.away || before != nil && !os.SameFile(before, info)
	if back {
		root.away, root.problem = false, ""
	}
	if before != nil && !os.SameFile(before, info) { // another disk or share is here now
		root.scanned = false
	}
	root.id, root.path = info, path
	w.mu.Unlock()
	if back && w.listen != nil {
		w.listen(root)
	}
	return true
}

// scan reads one tree. The first time it only learns.
func (w *documentWatch) scan(ctx context.Context, n int, learn bool) {
	root := w.roots[n]
	if !w.present(root) {
		return
	}
	w.mu.Lock()
	w.pass++
	pass := w.pass
	w.mu.Unlock()
	pace := pacer{}
	changed, dirs, complete := 0, 0, true
	stack := []string{root.path}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if dirs++; dirs > maxWatchDirs {
			complete = false
			break
		}
		f, err := os.Open(dir)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		for {
			list, err := f.ReadDir(512)
			for _, d := range list {
				if ctx.Err() != nil {
					_ = f.Close()
					return
				}
				path := filepath.Join(dir, d.Name())
				if d.IsDir() {
					if !w.skipped(path) {
						stack = append(stack, path)
					}
					continue
				}
				if !d.Type().IsRegular() {
					continue
				}
				if w.compare(n, path, d, pass, learn, changed < maxComparedNew) {
					changed++
				}
				if learn {
					pace.rest(ctx)
				}
			}
			if err != nil || len(list) == 0 {
				break
			}
		}
		_ = f.Close()
	}
	var found []docFinding
	w.mu.Lock()
	if complete && !learn {
		now := w.now()
		for key, f := range w.files {
			if int(f.root) == n && f.pass != pass && f.goneAt == 0 {
				found = append(found, w.removedKey(root, key, now)...)
			}
		}
	}
	root.scanned = true
	if !complete && root.problem == "" {
		root.problem = "some folders could not be read or are beyond the limit"
	}
	w.mu.Unlock()
	w.send(found)
}

// compare reports whether the file is new or has changed.
func (w *documentWatch) compare(n int, path string, d fs.DirEntry, pass uint16, learn, may bool) bool {
	info, err := d.Info()
	if err != nil {
		return false
	}
	facts, key := factsOf(info), w.key(path)
	w.mu.Lock()
	f, ok := w.files[key]
	same := ok && f.stamp == facts.stamp && f.goneAt == 0
	if ok {
		f.pass = pass
		if same || !may {
			w.files[key] = f
		}
	}
	live := w.roots[n].live
	w.mu.Unlock()
	if same || !may {
		return false
	}
	if !learn && time.Since(info.ModTime()).Abs() < w.still {
		return false // somebody may still be writing; the next round reads it
	}
	if !learn || ok {
		w.handle(docChange{path: path, listed: true, created: !ok})
		return true
	}
	kind := contentUnknown
	if facts.offline {
		w.count(&w.offline)
	} else if kind, err = readSample(path, info.Size()); err != nil {
		w.count(&w.unreadable)
	}
	w.mu.Lock()
	if _, raced := w.files[key]; !raced || !live {
		// The time of the last change is enough here. Later a file that somebody
		// unpacked with an old date counts as new.
		w.remember(key, docFile{stamp: facts.stamp, since: w.seconds(info.ModTime()), dir: w.dirKey(path), root: uint8(n), pass: pass, kind: kind}) // #nosec G115 -- at most 64 folders
	}
	w.mu.Unlock()
	return true
}

// pacer keeps the first reading of a large folder at a fifth of one processor.
type pacer struct{ since time.Time }

func (p *pacer) rest(ctx context.Context) {
	if p.since.IsZero() {
		p.since = time.Now()
		return
	}
	worked := time.Since(p.since)
	if worked < 20*time.Millisecond {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(4 * worked):
	}
	p.since = time.Now()
}
