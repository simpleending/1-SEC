//go:build !windows

package exposure

import (
	"runtime"
	"time"
)

func newHostReader(root string) hostReader {
	if runtime.GOOS == "darwin" {
		return macHost{root, time.Now}
	}
	return linuxHost{root, time.Now}
}
