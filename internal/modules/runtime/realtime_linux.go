//go:build linux

package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	m.started, m.fd = true, fd
	m.mu.Unlock()

	incomplete := false
	for _, root := range m.paths {
		if !m.addRecursive(root) {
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

func (m *linuxRealtimeFileMonitor) addRecursive(root string) bool {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return false
	}
	complete := true
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			complete = false
			return nil
		}
		if d.IsDir() && m.addWatch(path) != nil {
			complete = false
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
	const eventSize = int(unsafe.Sizeof(syscall.InotifyEvent{}))
	for offset := 0; offset+eventSize <= len(buf); {
		raw := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
		offset += eventSize
		if offset+int(raw.Len) > len(buf) {
			break
		}

		name := strings.TrimRight(string(buf[offset:offset+int(raw.Len)]), "\x00")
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
		delete(m.wds, wd)
	}
	m.mu.Unlock()
	if bindingLost {
		gap("watch_binding_lost")
		return
	}
	if dir == "" {
		return
	}
	path := dir
	if name != "" {
		path = filepath.Join(dir, name)
	}
	if mask&syscall.IN_ISDIR != 0 && mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 && !m.addRecursive(path) {
		gap("watch_registration_incomplete")
	}
	if changeType := inotifyChangeType(mask); changeType != "" {
		emit(FileChange{Path: path, Type: changeType})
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
