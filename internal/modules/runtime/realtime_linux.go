//go:build linux

package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

type linuxRealtimeFileMonitor struct {
	paths   []string
	fd      int
	mu      sync.Mutex
	wds     map[int]string
	started bool
}

func newRealtimeFileMonitor(paths []string) realtimeFileMonitor {
	return &linuxRealtimeFileMonitor{
		paths: paths,
		fd:    -1,
		wds:   make(map[int]string),
	}
}

func (m *linuxRealtimeFileMonitor) Start(ctx context.Context, emit func(FileChange), gap func(string)) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("real-time file monitor already started")
	}
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if ctx.Err() != nil { // stopped before the start got here
		m.mu.Unlock()
		_ = syscall.Close(fd)
		return ctx.Err()
	}
	m.started, m.fd = true, fd
	m.mu.Unlock()

	incomplete := false
	for _, root := range m.paths {
		if !m.addRecursive(root, nil, gap) {
			incomplete = true
		}
	}
	m.mu.Lock()
	attached := len(m.wds) > 0
	m.mu.Unlock()
	if !attached {
		_ = m.Close()
		return errors.New("no real-time watch paths available")
	}
	if incomplete {
		gap("watch_registration_incomplete")
	}

	go m.readLoop(ctx, emit, gap)
	return nil
}

func (m *linuxRealtimeFileMonitor) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fd < 0 {
		return nil
	}
	err := syscall.Close(m.fd)
	m.fd = -1
	m.wds = make(map[int]string)
	return err
}

const maxListedNewFiles = 10000

// remoteDrives are file systems that answer over a network or through another
// program. A whole Windows drive can be mounted below /tmp, for example.
var remoteDrives = map[uint32]bool{
	0x01021997: true, // 9p, such as Windows drives in WSL
	0x6969:     true, // NFS
	0x517b:     true, // SMB
	0xff534d42: true, // CIFS
	0xfe534d42: true, // SMB2
	0x65735546: true, // FUSE, such as sshfs
	0x00c36400: true, // Ceph
	0x5346414f: true, // AFS
}

var isRemoteDrive = func(path string) bool {
	var fs syscall.Statfs_t
	// #nosec G115 -- the kernel's type numbers have 32 bits.
	return syscall.Statfs(path, &fs) == nil && remoteDrives[uint32(fs.Type)]
}

var deviceOf = func(path string) uint64 {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return 0
	}
	return uint64(st.Dev)
}

// addRecursive watches a folder tree. When it appeared while watching, found is
// called for each file in it, because those were written before the watch.
// Network drives below root are left out and reported to gap.
func (m *linuxRealtimeFileMonitor) addRecursive(root string, found, gap func(string)) bool {
	if !dirExists(root) {
		return found != nil // a folder that is gone again has nothing left to watch
	}
	complete, listed, device := true, 0, deviceOf(root)
	if found != nil { // the new folder itself can be a drive
		device = deviceOf(filepath.Dir(root))
	}
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			complete = complete && (found != nil && errors.Is(err, os.ErrNotExist))
			return nil
		}
		if d.IsDir() {
			if deviceOf(path) != device && isRemoteDrive(path) {
				gap("network_drive_not_watched")
				return filepath.SkipDir
			}
			err := m.addWatch(path)
			if errors.Is(err, os.ErrClosed) {
				return filepath.SkipAll
			}
			if err != nil && dirExists(path) {
				complete = false
			}
		} else if found != nil && d.Type().IsRegular() {
			if listed++; listed > maxListedNewFiles {
				complete = false
				return filepath.SkipAll
			}
			found(path)
		}
		return nil
	})
	return complete && walkErr == nil
}

func (m *linuxRealtimeFileMonitor) addWatch(path string) error {
	mask := uint32(syscall.IN_CREATE | syscall.IN_MODIFY | syscall.IN_CLOSE_WRITE |
		syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_DELETE |
		syscall.IN_ATTRIB | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fd < 0 {
		return os.ErrClosed
	}
	wd, err := syscall.InotifyAddWatch(m.fd, path, mask)
	if err != nil {
		return err
	}
	m.wds[wd] = path
	return nil
}

func (m *linuxRealtimeFileMonitor) readLoop(ctx context.Context, emit func(FileChange), gap func(string)) {
	defer m.Close()
	buf := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// This descriptor is nonblocking. Keep it owned until Read returns
		// so Close cannot recycle it while a read begins.
		m.mu.Lock()
		if m.fd < 0 {
			m.mu.Unlock()
			return
		}
		n, err := syscall.Read(m.fd, buf)
		m.mu.Unlock()
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				select {
				case <-ctx.Done():
					return
				default:
					syscall.Select(0, nil, nil, nil, &syscall.Timeval{Usec: 50_000})
					continue
				}
			}
			gap("watch_read_failed")
			return
		}
		m.parseEvents(buf[:n], emit, gap)
	}
}

func (m *linuxRealtimeFileMonitor) parseEvents(buf []byte, emit func(FileChange), gap func(string)) {
	// The kernel record is 16 bytes; Go pads its struct to 20.
	const eventSize = syscall.SizeofInotifyEvent
	for offset := 0; offset+eventSize <= len(buf); {
		raw := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
		offset += eventSize
		if offset+int(raw.Len) > len(buf) {
			break
		}

		// The name ends at its first zero byte; what follows is padding.
		name, _, _ := strings.Cut(string(buf[offset:offset+int(raw.Len)]), "\x00")
		offset += int(raw.Len)

		m.handleWatchEvent(raw.Mask, int(raw.Wd), name, emit, gap)
	}
}

func (m *linuxRealtimeFileMonitor) handleWatchEvent(mask uint32, wd int, name string, emit func(FileChange), gap func(string)) {
	// Overflow has no directory binding and must be recognized before
	// looking up the watch descriptor.
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		gap("watch_event_gap")
		return
	}
	bindingLost := mask&(syscall.IN_IGNORED|syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0
	m.mu.Lock()
	dir := m.wds[wd]
	if bindingLost {
		if mask&syscall.IN_MOVE_SELF != 0 && dir != "" && !m.isRoot(dir) && dirExists(dir) {
			// Renamed inside a watched folder. That folder's event came first and
			// already gave this watch its new name.
			m.mu.Unlock()
			return
		}
		m.forget(wd, dir)
	}
	root := dir != "" && m.isRoot(dir)
	m.mu.Unlock()
	if bindingLost {
		if root { // ordinary folders come and go
			gap("watch_binding_lost")
		}
		return
	}
	if dir == "" {
		return
	}
	path := dir
	if name != "" {
		path = filepath.Join(dir, name)
	}
	if mask&syscall.IN_ISDIR != 0 && mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
		if !m.addRecursive(path, func(file string) { emit(FileChange{Path: file, Type: "created"}) }, gap) {
			gap("watch_registration_incomplete")
		}
	}
	if changeType := inotifyChangeType(mask); changeType != "" {
		emit(FileChange{Path: path, Type: changeType})
	}
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func (m *linuxRealtimeFileMonitor) isRoot(dir string) bool {
	return slices.ContainsFunc(m.paths, func(root string) bool { return filepath.Clean(root) == dir })
}

// forget drops a watch, and those below it when the folder moved out of sight.
func (m *linuxRealtimeFileMonitor) forget(wd int, dir string) {
	delete(m.wds, wd)
	if dir == "" || dirExists(dir) {
		return
	}
	if m.fd >= 0 {
		// #nosec G115 -- the system hands out watch numbers above zero.
		_, _ = syscall.InotifyRmWatch(m.fd, uint32(wd))
	}
	for other, path := range m.wds {
		if strings.HasPrefix(path, dir+string(filepath.Separator)) && !m.isRoot(path) {
			delete(m.wds, other)
			if m.fd >= 0 {
				// #nosec G115 -- as above.
				_, _ = syscall.InotifyRmWatch(m.fd, uint32(other))
			}
		}
	}
}

func inotifyChangeType(mask uint32) string {
	switch {
	case mask&syscall.IN_CREATE != 0:
		return "created"
	case mask&syscall.IN_CLOSE_WRITE != 0:
		return "close_write"
	case mask&syscall.IN_MODIFY != 0:
		return "modified"
	case mask&syscall.IN_MOVED_TO != 0:
		return "moved_to"
	case mask&syscall.IN_MOVED_FROM != 0:
		return "moved_from"
	case mask&syscall.IN_DELETE != 0:
		return "deleted"
	case mask&syscall.IN_ATTRIB != 0:
		return "attrib"
	default:
		return ""
	}
}
