//go:build !windows

package collect

import "os"

func openFollowingLog(path string) (*os.File, error) {
	return os.Open(path)
}

func listFolder(path string) (*os.File, error) {
	return os.Open(path)
}
