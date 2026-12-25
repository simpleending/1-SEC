//go:build !windows

package core

import (
	"io/fs"
	"os"
	"syscall"
)

// keepOwner lets the engine's own user still read a file that root replaced.
func keepOwner(path string, old fs.FileInfo) error {
	st, ok := old.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) == os.Geteuid() {
		return nil
	}
	return os.Chown(path, int(st.Uid), int(st.Gid))
}
