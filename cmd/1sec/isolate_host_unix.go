//go:build !windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"time"
)

func newIsolator() (*isolator, error) {
	i := &isolator{closed: closedFolder, now: time.Now}
	switch runtime.GOOS {
	case "linux":
		i.folder = "/run/1sec-isolate" // gone after a restart, as the rules are
		i.system = linuxIsolation{run: feedSystemTool, has: func(tool string) bool {
			_, err := systemTool(tool)
			return err == nil
		}, usesIP6: func() bool {
			data, err := os.ReadFile("/proc/net/if_inet6")
			return err == nil && len(data) > 0
		}}
	case "darwin":
		i.folder = launchdFolder
		i.system = macIsolation{run: feedSystemTool, folder: i.folder, wait: time.Sleep}
	default:
		return nil, fmt.Errorf("1sec isolate works on Linux, macOS and Windows, not on %s", runtime.GOOS)
	}
	return i, nil
}
