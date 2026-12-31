package runtime

import (
	"io/fs"
	"syscall"
	"time"
)

// statusChanged is a time that the owner of a file cannot set, unlike the
// modification time.
func statusChanged(info fs.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)) //nolint:unconvert // 32 bits on some processors
	}
	return time.Time{}
}
