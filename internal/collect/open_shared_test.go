//go:build !windows

package collect

import "os"

func openShared(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
}
