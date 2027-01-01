package ransomware

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"golang.org/x/sys/unix"
)

type fileFacts struct {
	stamp   uint64 // changes when the content may have changed
	born    time.Time
	offline bool // the content is not on this computer
}

// factsOf uses the time of the last change that programs cannot set back.
func factsOf(info fs.FileInfo) fileFacts {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFacts{stamp: mix(uint64(info.Size()), uint64(info.ModTime().UnixNano())), born: info.ModTime()} // #nosec G115 -- only compared
	}
	changed := time.Unix(st.Ctim.Unix())
	born := info.ModTime()
	if changed.After(born) {
		born = changed
	}
	return fileFacts{stamp: mix(uint64(info.Size()), uint64(info.ModTime().UnixNano()), uint64(changed.UnixNano()), st.Ino), born: born} // #nosec G115 -- only compared
}

// openSample does not wait for a pipe, follow a link or change the time of the
// last read.
func openSample(path string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(path, flags|unix.O_NOATIME, 0)
	if errors.Is(err, unix.EPERM) { // only the owner may ask for that
		fd, err = unix.Open(path, flags, 0)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// The system tells when a program has finished writing, so there is no wait.
const noticeSettle = 0

func newWriterSearch() writerSearch { return nil }

const folderEvents = unix.FAN_CREATE | unix.FAN_CLOSE_WRITE | unix.FAN_DELETE | unix.FAN_ONDIR | unix.FAN_EVENT_ON_CHILD

// folderGuard receives the changes in some folders together with the program
// that made them (fanotify, Linux 5.9 and later, administrator rights).
type folderGuard struct {
	fd      int
	rename  uint64 // how this kernel reports a new name
	h       noticeHandler
	deep    bool
	skip    []string
	folders map[string]string // the system's handle of a folder, and its path
	handles map[string]string // the other way round
	runs    map[uint32]seenRun
	from    map[int32]string // old names that wait for the new one
}

type seenRun struct {
	run *core.ProcessRun
	at  time.Time
}

func watchFolders(ctx context.Context, roots, skip []string, deep bool, h noticeHandler) {
	g := &folderGuard{h: h, deep: deep, skip: skip, folders: map[string]string{}, handles: map[string]string{}, runs: map[uint32]seenRun{}, from: map[int32]string{}}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		for _, root := range roots {
			h.state(root, false, false, "needs Linux 5.9 and administrator rights to name programs: "+err.Error())
		}
		return
	}
	g.fd = fd
	g.rename = unix.FAN_RENAME // Linux 5.17
	if len(roots) > 0 && unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, folderEvents|g.rename, unix.AT_FDCWD, roots[0]) != nil {
		g.rename = unix.FAN_MOVED_FROM | unix.FAN_MOVED_TO
	}
	watched := 0
	for _, root := range roots {
		if err := g.add(root, nil); err != nil {
			h.state(root, false, false, "this folder does not report changes: "+err.Error())
			continue
		}
		watched++
		h.state(root, true, os.Geteuid() == 0, "")
	}
	if watched == 0 {
		_ = unix.Close(fd)
		return
	}
	h.run(func() { g.read(ctx) })
}

// add watches a folder and those below it. found is called for each file that
// was there already.
func (g *folderGuard) add(root string, found func(string)) error {
	var first error
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				first = err
			}
			return nil
		}
		if !d.IsDir() {
			if found != nil && d.Type().IsRegular() {
				found(path)
			}
			return nil
		}
		for _, skip := range g.skip {
			if below(path, skip) {
				return filepath.SkipDir
			}
		}
		if path != root && !g.deep {
			return filepath.SkipDir
		}
		if len(g.folders) >= maxWatchDirs {
			first = errors.New("too many folders")
			return filepath.SkipAll
		}
		if err := g.mark(path); err != nil && !errors.Is(err, unix.ENOENT) {
			first = err
			return filepath.SkipAll
		}
		return nil
	})
	if first == nil {
		first = err
	}
	return first
}

func (g *folderGuard) mark(path string) error {
	if err := unix.FanotifyMark(g.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR|unix.FAN_MARK_DONT_FOLLOW, folderEvents|g.rename, unix.AT_FDCWD, path); err != nil {
		return err
	}
	handle, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
	if err != nil {
		return err
	}
	var disk unix.Statfs_t
	if err := unix.Statfs(path, &disk); err != nil {
		return err
	}
	number := make([]byte, 8)
	_, _ = binary.Encode(number, binary.NativeEndian, disk.Fsid.Val)
	key := handleKey(number, handle.Type(), handle.Bytes())
	g.folders[key], g.handles[path] = path, key
	return nil
}

func (g *folderGuard) read(ctx context.Context) {
	defer unix.Close(g.fd)
	buf := make([]byte, 256<<10)
	for ctx.Err() == nil {
		// #nosec G115 -- the kernel returns descriptors as a C int, so this one fits.
		poll := [1]unix.PollFd{{Fd: int32(g.fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(poll[:], 200); n == 0 || errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			g.h.gap()
			return
		}
		n, err := unix.Read(g.fd, buf)
		if err != nil {
			continue
		}
		events, whole := parseFolderEvents(buf[:n])
		if !whole {
			g.h.gap()
		}
		for _, e := range events {
			g.take(e)
		}
	}
}

// who reads the program at once, because it can end at any moment. What is kept
// is only for a flood, because a shell becomes another program when it starts one.
func (g *folderGuard) who(pid int32) *core.ProcessRun {
	if pid <= 0 {
		return nil
	}
	now := time.Now()
	if s, ok := g.runs[uint32(pid)]; ok && now.Sub(s.at) < 50*time.Millisecond {
		return s.run
	}
	if len(g.runs) > 4096 {
		clear(g.runs)
	}
	run, err := core.FindProcess(uint32(pid))
	if err != nil {
		return nil
	}
	g.runs[uint32(pid)] = seenRun{&run, now}
	return &run
}

func (g *folderGuard) take(e folderEvent) {
	if e.mask&unix.FAN_Q_OVERFLOW != 0 {
		g.h.gap()
		return
	}
	if int(e.pid) == os.Getpid() {
		return
	}
	path := g.path(e.where)
	switch {
	case e.mask&unix.FAN_RENAME != 0:
		g.moved(e, g.path(e.before), path)
	case e.mask&unix.FAN_MOVED_FROM != 0: // the new name follows
		if len(g.from) > 1024 {
			clear(g.from)
		}
		if old := g.from[e.pid]; old != "" {
			g.h.change(docChange{path: old, gone: true, run: g.who(e.pid)})
		}
		g.from[e.pid] = path
	case e.mask&unix.FAN_MOVED_TO != 0:
		old := g.from[e.pid]
		delete(g.from, e.pid)
		g.moved(e, old, path)
	case path == "":
	case e.mask&unix.FAN_ONDIR != 0:
		if e.mask&unix.FAN_CREATE != 0 && g.deep {
			g.newFolder(path, e.pid)
		}
		if e.mask&unix.FAN_DELETE != 0 {
			delete(g.folders, g.handles[path])
			delete(g.handles, path)
		}
	default:
		// One record can hold several changes of the same file.
		if e.mask&(unix.FAN_CREATE|unix.FAN_CLOSE_WRITE) != 0 {
			g.h.change(docChange{path: path, created: e.mask&unix.FAN_CREATE != 0, run: g.who(e.pid)})
		}
		if e.mask&unix.FAN_DELETE != 0 {
			g.h.change(docChange{path: path, gone: true, run: g.who(e.pid)})
		}
	}
}

func (g *folderGuard) moved(e folderEvent, old, path string) {
	if e.mask&unix.FAN_ONDIR != 0 {
		if old != "" && path != "" {
			for key, dir := range g.folders {
				if below(dir, old) {
					moved := path + dir[len(old):]
					delete(g.handles, dir)
					g.folders[key], g.handles[moved] = moved, key
				}
			}
		}
		if path != "" && g.deep {
			g.newFolder(path, e.pid)
		}
		return
	}
	switch {
	case path != "":
		g.h.change(docChange{path: path, old: old, run: g.who(e.pid)})
	case old != "":
		g.h.change(docChange{path: old, gone: true, run: g.who(e.pid)})
	}
}

func (g *folderGuard) newFolder(path string, pid int32) {
	run := g.who(pid)
	err := g.add(path, func(file string) { g.h.change(docChange{path: file, listed: true, run: run}) })
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		g.h.gap()
	}
}

func (g *folderGuard) path(w folderPlace) string {
	dir, ok := g.folders[w.folder]
	if !ok || w.name == "" || w.name == "." {
		return ""
	}
	return filepath.Join(dir, w.name)
}
