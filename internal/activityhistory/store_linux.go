//go:build linux

package activityhistory

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const finalName = "onesec-activity-summary-v1.json"
const stageName = ".onesec-activity-summary-v1.pending"

func privateFile(s *unix.Stat_t) bool {
	// #nosec G115 -- a Linux user number has 32 bits.
	return s.Mode&unix.S_IFMT == unix.S_IFREG && s.Uid == uint32(os.Geteuid()) && s.Mode&0077 == 0 && s.Nlink == 1
}

func readCurrent(dir int) ([]byte, error) {
	fd, e := unix.Openat(dir, finalName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(e, unix.ENOENT) {
		return nil, nil
	}
	if e != nil {
		return nil, errBadStore
	}
	f := os.NewFile(uintptr(fd), finalName)
	defer f.Close()
	var s unix.Stat_t
	if unix.Fstat(fd, &s) != nil || !privateFile(&s) || s.Size < 1 || s.Size > diskLimit {
		return nil, errBadStore
	}
	b, e := io.ReadAll(io.LimitReader(f, diskLimit+1))
	if e != nil || int64(len(b)) != s.Size {
		return nil, errBadStore
	}
	return b, nil
}

// The operator supplies an existing private directory. Never traverse a final
// symlink, append to a caller's file, or follow a staged name. Lock the opened
// directory inode; a process death releases its lock without leaving a lease.
func withStore(path string, fn func([]byte) ([]byte, error)) error {
	if path == "" {
		return errBadStore
	}
	fd, e := unix.Open(filepath.Clean(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return errBadStore
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	// #nosec G115 -- a Linux user number has 32 bits.
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return errBadStore
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("activity history directory busy or locking unsupported")
	}
	prior, e := readCurrent(fd)
	if e != nil {
		return e
	}
	data, e := fn(prior)
	if e != nil || data == nil {
		return e
	}
	// An interrupted write may have left one private temporary file. The last
	// confirmed file is untouched until the synced replacement is renamed.
	var temp unix.Stat_t
	e = unix.Fstatat(fd, stageName, &temp, unix.AT_SYMLINK_NOFOLLOW)
	if e == nil {
		if !privateFile(&temp) || temp.Size > diskLimit {
			return errBadStore
		}
		if unix.Unlinkat(fd, stageName, 0) != nil {
			return errBadStore
		}
	} else if !errors.Is(e, unix.ENOENT) {
		return errBadStore
	}
	dest, e := unix.Openat(fd, stageName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return errBadStore
	}
	pending := true
	defer func() {
		if pending {
			_ = unix.Unlinkat(fd, stageName, 0)
		}
	}()
	f := os.NewFile(uintptr(dest), stageName)
	n, e := f.Write(data)
	if n != len(data) && e == nil {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	closed := f.Close()
	if e != nil || closed != nil {
		return errBadStore
	}
	if unix.Renameat(fd, stageName, fd, finalName) != nil {
		return errBadStore
	}
	pending = false
	if unix.Fsync(fd) != nil {
		return errors.New("checkpoint renamed; durability unconfirmed (directory sync failed)")
	}
	return nil
}
