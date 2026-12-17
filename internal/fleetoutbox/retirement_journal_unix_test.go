//go:build linux || darwin

package fleetoutbox

import (
	"os"
	"path/filepath"
	"testing"
)

func newRetirementJournalFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal("create disposable private journal")
	}
	if data != nil {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("create disposable pending record")
		}
		if n, err := f.Write(data); err != nil || n != len(data) {
			_ = f.Close()
			t.Fatal("write disposable pending record")
		}
		errSync, errClose := f.Sync(), f.Close()
		if errSync != nil || errClose != nil {
			t.Fatal("persist disposable pending record")
		}
	}
	return dir
}
