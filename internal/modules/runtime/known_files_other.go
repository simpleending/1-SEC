//go:build !linux

package runtime

import (
	"io/fs"
	"time"
)

func statusChanged(fs.FileInfo) time.Time { return time.Time{} }
