//go:build darwin || linux

package installownership

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func portableUser() bool { return os.Geteuid() != 0 && os.Geteuid() == os.Getuid() }
func portableOwner(_ string, st os.FileInfo) bool {
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && int64(raw.Uid) == int64(os.Geteuid()) && st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) == 0 && (st.IsDir() || st.Mode()&0100 != 0)
}
func uniqueProgram(f *os.File) bool {
	var st unix.Stat_t
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Nlink == 1
}
func lockProgram(path string, exclusive bool) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	op := unix.LOCK_SH
	if exclusive {
		op = unix.LOCK_EX
	}
	if err = unix.Flock(fd, op|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func preserveProgram(old, next *os.File, st os.FileInfo) error {
	if err := copyProgramAttrs(int(old.Fd()), int(next.Fd())); err != nil {
		return err
	}
	return next.Chmod(st.Mode().Perm())
}
func publishPortable(path, stage string) (string, func() error, error) {
	swap := func() error { return exchangePrograms(path, stage) }
	if err := swap(); err != nil {
		return "", nil, err
	}
	return stage, swap, nil
}
func syncProgramDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
