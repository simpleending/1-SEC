//go:build linux || darwin

package core

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openPrivateFleetRetireLeaf(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

func privateFleetRetireOwner(_ *os.File, info os.FileInfo, directory bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	if directory {
		return info.IsDir() && info.Mode().Perm() == 0700
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && stat.Nlink == 1
}
