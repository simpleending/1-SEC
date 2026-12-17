//go:build linux || darwin

package aiengine

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func privateOpenRouterTicket(_ *os.File, info os.FileInfo) bool {
	return ownedOpenRouterPath(info, 0600)
}

func privateOpenRouterRoot(_ *os.File, info os.FileInfo) bool {
	return info.IsDir() && ownedOpenRouterPath(info, 0700)
}

func ownedOpenRouterPath(info os.FileInfo, mode os.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm() == mode
}

func openOpenRouterLocalGrant(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

func lockOpenRouterTicket(file *os.File, _ int64) (func(), error) {
	fd := int(file.Fd())
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN) }, nil
}
