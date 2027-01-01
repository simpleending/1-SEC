package collect

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Whoever owns delivered logs may delete them at any moment, also while 1-SEC
// looks into their folder. Windows refuses that when a reader does not allow it.
func TestFoldersCanBeDeletedWhileTheyAreRead(t *testing.T) {
	day := filepath.Join(t.TempDir(), "2027", "01")
	write(t, filepath.Join(day, "a.json"), []byte("{}"))
	folder, err := listFolder(day)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	file, err := openLogFile(filepath.Join(day, "a.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if names, err := folder.Readdirnames(10); err != nil || len(names) != 1 || names[0] != "a.json" {
		t.Errorf("%v %v", names, err)
	}
	if err := os.RemoveAll(filepath.Dir(day)); err != nil {
		t.Errorf("the owner cannot delete the folder: %v", err)
	}
	if _, err := listFolder(day); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a folder that is gone: %v", err)
	}
}

func TestFilesBesideFoldersAreNoFault(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "readme.txt"), []byte("x"))
	write(t, filepath.Join(root, "h=00", "PT1H.json"), []byte("{}"))
	found, crowded, err := finishedFiles(filepath.Join(root, "*", "*.json"))
	if len(found) != 1 || crowded || err != nil {
		t.Errorf("%v %v %v", found, crowded, err)
	}
}
