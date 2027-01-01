//go:build !linux && !windows

package ransomware

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type fileFacts struct {
	stamp   uint64 // changes when the content may have changed
	born    time.Time
	offline bool // the content is not on this computer
}

// openSample does not wait for a pipe or follow a link.
func openSample(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

const noticeSettle = 0

func newWriterSearch() writerSearch { return nil }

// watchFolders has nothing to offer here. The folders are compared instead.
func watchFolders(_ context.Context, roots, _ []string, _ bool, h noticeHandler) {
	for _, root := range roots {
		h.state(root, false, false, "")
	}
}
