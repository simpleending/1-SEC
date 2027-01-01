//go:build !windows

package aitools

import (
	"os"
	"path/filepath"
)

// openToOthers: every user may write to the file, or may replace it.
func openToOthers(path string) bool {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o002 != 0 {
		return true
	}
	info, err := os.Stat(filepath.Dir(path))
	return err == nil && info.Mode().Perm()&0o002 != 0 && info.Mode()&os.ModeSticky == 0
}
