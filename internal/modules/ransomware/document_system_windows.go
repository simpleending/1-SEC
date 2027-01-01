package ransomware

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/1sec-project/1sec/internal/core"
	"golang.org/x/sys/windows"
)

type fileFacts struct {
	stamp   uint64 // changes when the content may have changed
	born    time.Time
	offline bool // the content is not on this computer
}

func factsOf(info fs.FileInfo) fileFacts {
	f := fileFacts{born: info.ModTime()}
	created := int64(0)
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		created = d.CreationTime.Nanoseconds()
		if at := time.Unix(0, created); at.After(f.born) {
			f.born = at
		}
		f.offline = d.FileAttributes&(windows.FILE_ATTRIBUTE_OFFLINE|windows.FILE_ATTRIBUTE_RECALL_ON_OPEN|windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0
	}
	f.stamp = mix(uint64(info.Size()), uint64(info.ModTime().UnixNano()), uint64(created)) // #nosec G115 -- only compared
	return f
}

// openSample lets other programs write, rename and delete the file meanwhile.
func openSample(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_NO_RECALL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// The system reports each write, so a file is read when it has been quiet.
const noticeSettle = 150 * time.Millisecond

// folderReader holds what the system writes to while it waits for changes, so
// it must not move.
type folderReader struct {
	wait windows.Overlapped
	buf  [64 << 10]byte
}

func watchFolders(ctx context.Context, roots, skip []string, deep bool, h noticeHandler) {
	for _, root := range roots {
		name, err := windows.UTF16PtrFromString(root)
		if err != nil {
			h.state(root, false, false, err.Error())
			continue
		}
		dir, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
		if err != nil {
			h.state(root, false, false, "this folder does not report changes: "+err.Error())
			continue
		}
		h.state(root, true, false, "")
		ready := make(chan struct{})
		h.run(func() { readFolder(ctx, dir, root, deep, h, ready) })
		<-ready // changes before the first request are not reported
	}
}

const folderChanges = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME | windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_LAST_WRITE

func readFolder(ctx context.Context, dir windows.Handle, root string, deep bool, h noticeHandler, ready chan struct{}) {
	first := sync.OnceFunc(func() { close(ready) })
	defer first()
	defer windows.CloseHandle(dir)
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		h.state(root, false, false, err.Error())
		return
	}
	defer windows.CloseHandle(event)
	r := &folderReader{}
	for ctx.Err() == nil {
		r.wait = windows.Overlapped{HEvent: event}
		_ = windows.ResetEvent(event)
		err := windows.ReadDirectoryChanges(dir, &r.buf[0], uint32(len(r.buf)), deep, folderChanges, nil, &r.wait, 0)
		first()
		if err != nil {
			h.state(root, false, false, "the watch ended: "+err.Error())
			h.gap()
			return
		}
		for {
			if got, _ := windows.WaitForSingleObject(event, 200); got == windows.WAIT_OBJECT_0 {
				break
			}
			if ctx.Err() != nil {
				// The system may write to r until it has confirmed the end.
				_ = windows.CancelIoEx(dir, &r.wait)
				var n uint32
				_ = windows.GetOverlappedResult(dir, &r.wait, &n, true)
				return
			}
		}
		var n uint32
		err = windows.GetOverlappedResult(dir, &r.wait, &n, false)
		switch {
		case errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR), err == nil && n == 0:
			h.gap() // more changes than fit
		case err != nil:
			h.state(root, false, false, "the watch ended: "+err.Error())
			h.gap()
			return
		default:
			tellChanges(r.buf[:n], root, h)
		}
	}
}

func tellChanges(b []byte, root string, h noticeHandler) {
	const head = 12
	old := ""
	for len(b) >= head {
		// #nosec G103 -- the system wrote this record, and its size is checked.
		i := (*windows.FileNotifyInformation)(unsafe.Pointer(&b[0]))
		if int(i.FileNameLength) > len(b)-head {
			h.gap()
			return
		}
		path := filepath.Join(root, windows.UTF16ToString(unsafe.Slice(&i.FileName, i.FileNameLength/2)))
		switch i.Action {
		case windows.FILE_ACTION_ADDED:
			h.change(docChange{path: path, created: true})
		case windows.FILE_ACTION_MODIFIED:
			h.change(docChange{path: path})
		case windows.FILE_ACTION_REMOVED:
			h.change(docChange{path: path, gone: true})
		case windows.FILE_ACTION_RENAMED_OLD_NAME:
			old = path
		case windows.FILE_ACTION_RENAMED_NEW_NAME:
			h.change(docChange{path: path, old: old})
			old = ""
		}
		if i.NextEntryOffset == 0 || int(i.NextEntryOffset) > len(b) {
			break
		}
		b = b[i.NextEntryOffset:]
	}
	if old != "" {
		h.change(docChange{path: old, gone: true})
	}
}

// writeSearch finds the program that writes into a folder. Windows tells it
// only to drivers. So the programs that write a lot are looked at while they
// work: the right one had files open for writing that are lost now. While the
// engine asks for the name of an open file, renaming that file can fail for a
// moment, so this starts only when several files are lost and ends soon.
type writeSearch struct {
	mu   sync.Mutex
	then []writeCounts // the last few looks, oldest first
}

type writeCounts struct {
	at    time.Time
	bytes map[processKey]int64
}

type processKey struct {
	pid   uint32
	start int64
}

func newWriterSearch() writerSearch { return &writeSearch{} }

func countWrites() map[processKey]int64 {
	size := uint32(4 << 20) // room for thousands of programs, so that one call is enough
	for range 4 {
		buf := make([]uint64, size/8)
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) && need < 64<<20 {
			size = need + 256<<10
			continue
		}
		if err != nil {
			return nil
		}
		out := map[processKey]int64{}
		for at := uintptr(0); at+unsafe.Sizeof(windows.SYSTEM_PROCESS_INFORMATION{}) <= uintptr(len(buf))*8; {
			// #nosec G103 -- the system wrote this list, and its size is checked.
			p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Add(unsafe.Pointer(&buf[0]), at))
			if p.UniqueProcessID > 4 {
				out[processKey{uint32(p.UniqueProcessID), p.CreateTime}] = p.WriteTransferCount // #nosec G115 -- Windows uses 32 bits for it
			}
			if p.NextEntryOffset == 0 {
				break
			}
			at += uintptr(p.NextEntryOffset)
		}
		return out
	}
	return nil
}

// glance keeps how much each program has written so far.
func (s *writeSearch) glance() {
	now := writeCounts{time.Now(), countWrites()}
	if now.bytes == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.then = append(s.then, now); len(s.then) > 8 {
		s.then = slices.Delete(s.then, 0, 1)
	}
}

const (
	proofFiles = 2 // one could be a coincidence
	maxWriters = 64
)

func (s *writeSearch) find(ctx context.Context, folder string, since time.Time, lost func(string) bool) (core.ProcessRun, bool) {
	full := fullPath(folder)
	s.mu.Lock()
	var before writeCounts
	for _, c := range s.then {
		if before.bytes == nil || c.at.Before(since.Add(-time.Second)) {
			before = c
		}
	}
	s.mu.Unlock()
	if before.bytes == nil {
		return core.ProcessRun{}, false
	}
	stuck, held := map[processKey]bool{}, map[processKey]map[string]bool{}
	own := uint32(os.Getpid()) // #nosec G115 -- Windows uses 32 bits for it
	for end := time.Now().Add(searchTime - time.Second/2); time.Now().Before(end) && ctx.Err() == nil; {
		type writer struct {
			key   processKey
			wrote int64
		}
		var writers []writer
		for key, n := range countWrites() {
			// A program that is new since then has written all of it since then.
			if wrote := n - before.bytes[key]; wrote > 0 && key.pid != own && !stuck[key] {
				writers = append(writers, writer{key, wrote})
			}
		}
		slices.SortFunc(writers, func(a, b writer) int { return cmp.Compare(b.wrote, a.wrote) })
		look := func(key processKey) {
			if stuck[key] {
				return
			}
			files, hung := writesBelow(key.pid, full)
			stuck[key] = hung
			for _, file := range files {
				if held[key] == nil {
					held[key] = map[string]bool{}
				}
				if len(held[key]) < 1000 {
					held[key][folder+file[len(full):]] = true
				}
			}
		}
		for range 5 { // each file is open only for a moment
			for _, w := range writers[:min(len(writers), maxWriters)] {
				if ctx.Err() != nil {
					return core.ProcessRun{}, false
				}
				look(w.key)
				for key := range held { // those that were there once are looked at most
					look(key)
				}
			}
			for key, files := range held {
				proof := 0
				for file := range files {
					if lost(file) {
						proof++
					}
				}
				if proof < proofFiles {
					continue
				}
				run, err := core.FindProcess(key.pid)
				if err == nil && run.Start == uint64(key.start) { // #nosec G115 -- a time after 1601
					return run, true
				}
			}
			time.Sleep(3 * time.Millisecond)
		}
	}
	return core.ProcessRun{}, false
}

type processHandle struct {
	Handle        windows.Handle
	HandleCount   uintptr
	PointerCount  uintptr
	GrantedAccess uint32
	ObjectType    uint32
	Attributes    uint32
	_             uint32
}

// writesBelow lists the files below the folder that the program has open for
// writing. hung is true when a handle of it does not answer.
func writesBelow(pid uint32, folder string) (files []string, hung bool) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return nil, false
	}
	buf := make([]uint64, 64<<10)
	var need uint32
	if windows.NtQueryInformationProcess(p, windows.ProcessHandleInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &need) != nil {
		_ = windows.CloseHandle(p)
		return nil, false
	}
	// #nosec G103 -- the system wrote this table; the count is kept inside it.
	list := unsafe.Slice((*processHandle)(unsafe.Pointer(&buf[2])), min(buf[0], uint64(len(buf)-2)*8/uint64(unsafe.Sizeof(processHandle{}))))
	answer := make(chan []string, 1)
	go func() {
		defer windows.CloseHandle(p)
		var found []string
		for _, h := range list {
			if path := writtenFile(p, h); path != "" && below(path, folder) && !strings.EqualFold(path, folder) {
				found = append(found, path)
			}
		}
		answer <- found
	}()
	// Asking about a pipe can wait for its other end.
	select {
	case files = <-answer:
		return files, false
	case <-time.After(300 * time.Millisecond):
		return nil, true
	}
}

func writtenFile(p windows.Handle, h processHandle) string {
	if h.GrantedAccess&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA) == 0 || h.GrantedAccess&windows.SYNCHRONIZE == 0 {
		return ""
	}
	var own windows.Handle
	if windows.DuplicateHandle(p, h.Handle, windows.CurrentProcess(), &own, windows.FILE_READ_ATTRIBUTES, false, 0) != nil {
		return ""
	}
	defer windows.CloseHandle(own)
	if kind, err := windows.GetFileType(own); err != nil || kind != windows.FILE_TYPE_DISK {
		return ""
	}
	return openedName(own)
}

// fullPath is the name that Windows gives for an open folder. The setting can
// name it through a junction, a drive made with subst or a short name.
func fullPath(folder string) string {
	name, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return folder
	}
	dir, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return folder
	}
	defer windows.CloseHandle(dir)
	return cmp.Or(openedName(dir), folder)
}

func openedName(file windows.Handle) string {
	name := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(file, &name[0], uint32(len(name)), 0)
	if err != nil || int(n) >= len(name) {
		return ""
	}
	path := windows.UTF16ToString(name[:n])
	if share, ok := strings.CutPrefix(path, `\\?\UNC\`); ok {
		path = `\\` + share
	}
	return strings.TrimPrefix(path, `\\?\`)
}
