package runtime

import "golang.org/x/sys/unix"

// fileNumber returns the inode, the disk as the kernel writes it, and how many names the file has.
func fileNumber(file string) (number uint64, disk uint32, names uint64) {
	var st unix.Stat_t
	if unix.Lstat(file, &st) != nil {
		return 0, 0, 0
	}
	return st.Ino, kernelDisk(st.Dev), uint64(st.Nlink)
}

func kernelDisk(dev uint64) uint32 { return unix.Major(dev)<<20 | unix.Minor(dev) }
