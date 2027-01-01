//go:build !windows

package runtime

import (
	"io/fs"
	"os"
	"path/filepath"
)

func realPath(path string) (string, error) { return filepath.EvalSymlinks(path) }

// everyoneReads is true when every account of this computer can read the file,
// so that showing it gives nothing away. Each folder above counts too.
func everyoneReads(path string, info fs.FileInfo) bool {
	need := fs.FileMode(0o004)
	if info.IsDir() {
		need = 0o005
	}
	if info.Mode().Perm()&need != need {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		above, err := os.Stat(dir)
		if err != nil || above.Mode().Perm()&0o001 == 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}
