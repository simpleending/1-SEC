package runtime

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const watchRefresh = 2 * time.Second

func watchSensitiveFiles(ctx context.Context, g *fileGuard) {
	list := func() (files, folders []string) {
		files, folders = sensitiveFolders()
		for _, root := range g.containers() {
			for _, file := range passwordFiles {
				files = append(files, root+file)
			}
			folders = append(folders, root+"/etc/sudoers.d", root+"/etc/pam.d", root+"/root/.ssh")
		}
		return files, folders
	}
	watchPaths(ctx, g, list, list)
}

// containers returns the top folder of each running container, as seen through
// one of its programs. Their files stay watched until the container ends.
func (g *fileGuard) containers() (roots []string) {
	g.newBox.Store(false)
	list, _ := os.ReadDir("/proc")
	own, _ := os.Readlink("/proc/self/ns/mnt")
	seen := map[string]bool{own: true, "": true}
	for _, d := range list {
		pid, err := strconv.ParseUint(d.Name(), 10, 31)
		if err != nil || g.place == nil {
			continue
		}
		space, _ := os.Readlink("/proc/" + d.Name() + "/ns/mnt")
		if seen[space] {
			continue
		}
		seen[space] = true
		box, known := g.boxes.Load(space)
		if !known {
			box = g.place(uint32(pid)).container != ""
			g.boxes.Store(space, box)
		}
		if box.(bool) && len(roots) < 200 {
			roots = append(roots, "/proc/"+d.Name()+"/root")
		}
	}
	g.boxes.Range(func(space, _ any) bool {
		if !seen[space.(string)] {
			g.boxes.Delete(space)
		}
		return true
	})
	return roots
}

// watchPaths marks the files again every two seconds, because a password change
// replaces /etc/shadow with a new file. The kernel only tells; it never waits.
func watchPaths(ctx context.Context, g *fileGuard, first, again func() (files, folders []string)) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC|unix.O_NOATIME)
	if err != nil {
		g.set("unavailable", 0) // needs administrator rights
		return
	}
	defer func() {
		_ = unix.Close(fd)
	}()
	defer listenFirst()()
	files, folders := first()
	_, statErr := os.Lstat(preloadFile)
	preload := statErr == nil
	mark := func() {
		n := 0
		for i, path := range append(files[:len(files):len(files)], folders...) {
			mask := uint64(unix.FAN_OPEN | unix.FAN_CLOSE_WRITE)
			if i >= len(files) {
				mask |= unix.FAN_EVENT_ON_CHILD
			}
			if unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_DONT_FOLLOW, mask, unix.AT_FDCWD, path) == nil {
				n++
			}
		}
		if _, err := os.Lstat(preloadFile); err == nil && !preload {
			preload = true
			g.opened(fileOpen{path: preloadFile, wrote: true}) // it did not exist before
		} else if err != nil {
			preload = false
		}
		state := "observed"
		if n == 0 {
			state = "unavailable"
		}
		g.set(state, n)
	}
	g.sizes(folders)
	mark()
	markMore := func() {
		if g.more == nil {
			return
		}
		for _, folder := range g.more() {
			_ = unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, unix.FAN_CLOSE_WRITE|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, folder)
		}
	}
	markMore()
	buf := make([]byte, 64<<10)
	last, lastList := time.Now(), time.Now()
	for ctx.Err() == nil {
		if time.Since(lastList) >= 30*time.Second || time.Since(lastList) >= time.Second && g.newBox.Load() {
			files, folders = again()
			g.sizes(folders)
			markMore()
			lastList, last = time.Now(), time.Time{}
		}
		if time.Since(last) >= watchRefresh {
			mark()
			last = time.Now()
		}
		// #nosec G115 -- the kernel returns descriptors as a C int, so this one fits.
		poll := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(poll[:], 200); n == 0 || err == unix.EINTR {
			continue
		} else if err != nil {
			g.set("unavailable", 0)
			return
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			continue
		}
		g.take(buf[:n])
	}
}

// take handles one batch of records. Each holds a descriptor that must be closed.
func (g *fileGuard) take(b []byte) {
	const size = int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))
	for len(b) >= size {
		// #nosec G103 -- the kernel wrote this record, and its size was checked.
		m := *(*unix.FanotifyEventMetadata)(unsafe.Pointer(&b[0]))
		if m.Vers != unix.FANOTIFY_METADATA_VERSION || int(m.Event_len) < size || int(m.Event_len) > len(b) {
			g.lost()
			return
		}
		b = b[m.Event_len:]
		if m.Mask&unix.FAN_Q_OVERFLOW != 0 {
			g.lost()
		}
		if m.Fd < 0 {
			continue
		}
		var st unix.Stat_t
		statErr := unix.Fstat(int(m.Fd), &st)
		path, linkErr := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(m.Fd)))
		_ = unix.Close(int(m.Fd))
		if statErr != nil || linkErr != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || m.Pid <= 0 {
			continue
		}
		g.opened(fileOpen{path: strings.TrimSuffix(path, " (deleted)"), pid: uint32(m.Pid), wrote: m.Mask&unix.FAN_CLOSE_WRITE != 0, size: st.Size, inode: st.Ino})
	}
}

// sizes remembers how large the logs are, to notice one that is emptied.
func (g *fileGuard) sizes(folders []string) {
	for _, folder := range folders {
		if !strings.HasPrefix(folder+"/", logFolder) {
			continue
		}
		list, _ := os.ReadDir(folder)
		for _, d := range list[:min(len(list), 1000)] {
			var st unix.Stat_t
			if d.Type().IsRegular() && unix.Lstat(folder+"/"+d.Name(), &st) == nil {
				g.logs.Add(st.Ino, knownLog{folder + "/" + d.Name(), st.Size})
			}
		}
	}
}
