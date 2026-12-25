//go:build !windows

package core

import "golang.org/x/sys/unix"

func freeDiskBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	// #nosec G115 -- the system reports no negative block size.
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
