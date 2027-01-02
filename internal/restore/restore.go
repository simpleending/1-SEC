// Package restore copies files out of copies that the system or the user's own
// backup program already has. It makes no copies itself, and it only ever writes
// into one new, empty folder.
package restore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxCopies    = 10_000
	maxEntries   = 5_000_000
	maxCompared  = 300_000 // names kept to find files that are only here
	maxExamples  = 20
	spareBytes   = 256 << 20 // stays free, so that the system goes on working
	checkFreeAll = 1 << 30
	sameTime     = 2 * time.Second // some file systems keep only even seconds
)

// Copy is the state of the folder at one time.
type Copy struct {
	ID    string // such as zfs:daily-3
	Time  time.Time
	About string

	base, rel string // folders on disk: where the copy starts, and our folder in it
	name      string // what the backup program calls it
}

// Kind is what an entry of a copy is.
type Kind uint8

// Only files are copied out.
const (
	File Kind = iota
	Folder
	Link
	Special
	Unreadable
)

// Entry is one thing in a copy. Path is relative to the folder and has slashes.
type Entry struct {
	Path string
	Size int64
	Time time.Time
	Kind Kind
}

// Source is one way to reach copies.
type Source interface {
	// Copies lists the copies that hold the folder. The notes say what was left out.
	Copies(ctx context.Context) (copies []Copy, notes []string, err error)
	// Read visits every entry of a copy. The reader is nil for everything but a
	// file, and also for files if content is false.
	Read(ctx context.Context, c Copy, content bool, visit func(Entry, io.Reader) error) error
	// OnDisk is true if single files can be read at little cost.
	OnDisk() bool
}

// Options are the parts of a run that differ in tests.
type Options struct {
	// Suspicious says that the content of a file looks encrypted.
	Suspicious func(name string, f io.ReaderAt, size int64) bool
	Free       func(dir string) (uint64, error)
}

// Defaults uses the disk of this computer.
func Defaults(suspicious func(string, io.ReaderAt, int64) bool) Options {
	return Options{Suspicious: suspicious, Free: core.FreeDiskBytes}
}

// Names counts files and keeps the first names.
type Names struct {
	Count int
	First []string
}

func (n *Names) add(name string) {
	if n.Count++; len(n.First) < maxExamples {
		n.First = append(n.First, name)
	}
}

// Skipped is what was not copied, by the reason.
type Skipped map[string]*Names

func (s Skipped) add(reason, name string) {
	if s[reason] == nil {
		s[reason] = &Names{}
	}
	s[reason].add(name)
}

// reasonFor says why an entry that is no file is not copied; "" for a folder.
func reasonFor(k Kind) string {
	switch k {
	case Link:
		return "a link, and 1-SEC follows none"
	case Special:
		return "not an ordinary file"
	case Unreadable:
		return "could not be read"
	}
	return ""
}

// ErrTooMany ends a run over an endless tree.
var ErrTooMany = fmt.Errorf("the folder holds more than %d entries; name a smaller folder", maxEntries)

func counted(visit func(Entry, io.Reader) error) func(Entry, io.Reader) error {
	seen := 0
	return func(e Entry, r io.Reader) error {
		if seen++; seen > maxEntries {
			return ErrTooMany
		}
		return visit(e, r)
	}
}

// Before gives the newest copy that is older than t. Copies without a known
// time do not count.
func Before(copies []Copy, t time.Time) (Copy, bool) {
	var best Copy
	for _, c := range copies {
		if !c.Time.IsZero() && c.Time.Before(t) && c.Time.After(best.Time) {
			best = c
		}
	}
	return best, !best.Time.IsZero()
}

// Difference compares a copy with the folder as it is now.
type Difference struct {
	Files      int
	Bytes      int64
	Missing    Names // only in the copy
	Changed    Names // other size or time
	Same       int   // same size and time; the content was not compared
	OnlyHere   Names
	AllChecked bool // false if there were too many files to fill OnlyHere
	Suspicious Names
	Looked     bool // the content of the copy was looked at for Suspicious
	Skipped    Skipped
}

func sameName(name string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(name)
	}
	return name
}

// Preview changes nothing.
func Preview(ctx context.Context, src Source, c Copy, folder string, o Options) (*Difference, error) {
	d := &Difference{Skipped: Skipped{}, Looked: src.OnDisk() && o.Suspicious != nil, AllChecked: true}
	here, err := os.OpenRoot(folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if here != nil {
		defer here.Close()
	}
	seen := map[string]bool{}
	err = src.Read(ctx, c, d.Looked, counted(func(e Entry, r io.Reader) error {
		if e.Kind == Folder {
			return nil
		}
		if len(seen) < maxCompared {
			seen[sameName(e.Path)] = true
		} else {
			d.AllChecked = false
		}
		if e.Kind != File {
			d.Skipped.add(reasonFor(e.Kind), e.Path)
			return nil
		}
		d.Files++
		d.Bytes += e.Size
		if f, ok := r.(io.ReaderAt); ok && d.Looked && o.Suspicious(e.Path, f, e.Size) {
			d.Suspicious.add(e.Path)
		}
		if here == nil {
			d.Missing.add(e.Path)
			return nil
		}
		switch now, err := here.Lstat(filepath.FromSlash(e.Path)); {
		case err != nil && errors.Is(err, fs.ErrNotExist):
			d.Missing.add(e.Path)
		case err != nil || !now.Mode().IsRegular() || now.Size() != e.Size || now.ModTime().Sub(e.Time).Abs() > sameTime:
			d.Changed.add(e.Path)
		default:
			d.Same++
		}
		return nil
	}))
	if err != nil {
		return nil, err
	}
	if here == nil || !d.AllChecked {
		return d, nil
	}
	walked := 0
	err = walk(here, ".", func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walked++; walked > maxEntries {
			return ErrTooMany
		}
		if err != nil {
			d.AllChecked = false
			return nil
		}
		if entry.IsDir() && (path == ".zfs" || path == ".snapshots") {
			return fs.SkipDir
		}
		if entry.Type().IsRegular() && !seen[sameName(path)] {
			d.OnlyHere.add(path)
		}
		return nil
	})
	return d, err
}

// Result is what CopyOut did. It is also given with an error, for what was done until then.
type Result struct {
	To         string
	Private    bool // only this account can read the files
	Copied     int
	Bytes      int64
	Skipped    Skipped
	Suspicious Names
}

// inside reports that path is folder or lies in it.
func inside(folder, path string) bool {
	rel, err := filepath.Rel(folder, path)
	return err == nil && filepath.IsLocal(rel)
}

// CheckTarget refuses a folder that is not new or empty, or that lies in the
// folder that was attacked. It gives the path without links.
func CheckTarget(folder, to string) (string, error) {
	to, err := filepath.Abs(to)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(to))
	if err != nil {
		return "", fmt.Errorf("the folder above %s must exist: %w", to, err)
	}
	to = filepath.Join(parent, filepath.Base(to))
	if inside(folder, to) {
		return "", fmt.Errorf("%s lies in the folder that you want back. Choose a place outside, best on another disk", to)
	}
	info, err := os.Lstat(to)
	if errors.Is(err, fs.ErrNotExist) {
		return to, nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a folder", to)
	}
	entries, err := os.ReadDir(to)
	if err != nil {
		return "", err
	}
	if len(entries) > 0 {
		return "", fmt.Errorf("%s is not empty. 1-SEC only copies into a new or empty folder, so that nothing is replaced", to)
	}
	return to, nil
}

// CopyOut copies the files of a copy into a new or empty folder.
func CopyOut(ctx context.Context, src Source, c Copy, folder, to string, o Options) (*Result, error) {
	to, err := CheckTarget(folder, to)
	if err != nil {
		return nil, err
	}
	files, need := 0, int64(0)
	if err := src.Read(ctx, c, false, counted(func(e Entry, _ io.Reader) error {
		if e.Kind == File {
			files++
			need += e.Size
		}
		return nil
	})); err != nil {
		return nil, err
	}
	if files == 0 {
		return nil, errors.New("this copy has no files in that folder")
	}
	disk := to // an empty disk can be mounted there
	if _, err := os.Lstat(to); err != nil {
		disk = filepath.Dir(to)
	}
	free, err := o.Free(disk)
	if err != nil {
		return nil, fmt.Errorf("the free space is not known: %w", err)
	}
	if wanted := uint64(max(need, 0)) + uint64(max(need, 0))/50 + spareBytes; free < wanted { // #nosec G115 -- not negative
		return nil, fmt.Errorf("there is not enough space: the copy needs %d MB with a reserve, and %d MB are free", wanted>>20, free>>20)
	}
	private := true
	switch err := os.Mkdir(to, 0o700); {
	case errors.Is(err, fs.ErrExist):
		// Its rights stay as they are. On Windows, new files take them over.
		private = runtime.GOOS != "windows"
	case err != nil:
		return nil, err
	default:
		if err := core.RestrictPrivatePath(to, true); err != nil {
			return nil, fmt.Errorf("the new folder cannot be kept private: %w", err)
		}
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	w := &writer{ctx: ctx, root: root, o: o, out: &Result{To: to, Private: private, Skipped: Skipped{}}}
	return w.out, src.Read(ctx, c, true, counted(w.entry))
}

type writer struct {
	ctx       context.Context
	root      *os.Root // nothing can be written outside of it
	o         Options
	out       *Result
	sinceLook int64
}

func (w *writer) entry(e Entry, r io.Reader) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	name := filepath.FromSlash(e.Path)
	if e.Kind == Folder && filepath.IsLocal(name) { // it can be empty, and a program can need it
		if err := w.root.MkdirAll(name, 0o700); err != nil {
			w.out.Skipped.add("the folder could not be made", e.Path)
		}
		return nil
	}
	if e.Kind != File {
		if reason := reasonFor(e.Kind); reason != "" {
			w.out.Skipped.add(reason, e.Path)
		}
		return nil
	}
	if r == nil || name == "." || !filepath.IsLocal(name) {
		w.out.Skipped.add("its name cannot be used here", e.Path)
		return nil
	}
	if dir := filepath.Dir(name); dir != "." {
		if err := w.root.MkdirAll(dir, 0o700); err != nil {
			w.out.Skipped.add("its folder could not be made", e.Path)
			return nil
		}
	}
	f, err := w.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) { // names that differ only in capital letters, on some disks
		w.out.Skipped.add("another file has the same name here", e.Path)
		return nil
	}
	if err != nil {
		w.out.Skipped.add("its name cannot be used here", e.Path)
		return nil
	}
	in := &watchedReader{ctx: w.ctx, r: r}
	n, err := io.Copy(f, in)
	if err == nil && n == e.Size {
		if w.o.Suspicious != nil && w.o.Suspicious(e.Path, f, n) {
			w.out.Suspicious.add(e.Path)
		}
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || n != e.Size {
		_ = w.root.Remove(name) // made a moment ago, and only a part of the file
		switch {
		case w.ctx.Err() != nil:
			return w.ctx.Err()
		case in.err != nil || err == nil && closeErr == nil:
			w.out.Skipped.add(reasonFor(Unreadable), e.Path)
			return nil
		}
		return fmt.Errorf("writing %s: %w", name, errors.Join(err, closeErr))
	}
	_ = w.root.Chtimes(name, e.Time, e.Time) // the time is a help, not a must
	w.out.Copied++
	w.out.Bytes += n
	if w.sinceLook += n; w.sinceLook >= checkFreeAll {
		w.sinceLook = 0
		if free, err := w.o.Free(w.out.To); err == nil && free < spareBytes {
			return errors.New("the disk is almost full, so copying stopped")
		}
	}
	return nil
}

// watchedReader tells a source that cannot be read from a disk that cannot be written.
type watchedReader struct {
	ctx context.Context
	r   io.Reader
	err error
}

func (w *watchedReader) Read(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.r.Read(p)
	if err != nil && err != io.EOF {
		w.err = err
	}
	return n, err
}
