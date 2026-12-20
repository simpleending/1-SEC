package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateCheckpointDirectoryRotation(t *testing.T) {
	base := t.TempDir()
	active, retained := filepath.Join(base, "active"), filepath.Join(base, "retained")
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := openPrivateDir(active)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// A rotation during publication must keep the operation on its original directory.
	if err := os.Rename(active, retained); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	const name = "reading.offline"
	if err := publishPrivateFile(root, name, []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := publishPrivateFile(root, name, []byte("later\n")); err == nil {
		t.Fatal("overwrote a retained file")
	}
	data, err := readPrivateFile(root, name, 6)
	if err != nil || string(data) != "first\n" {
		t.Fatalf("retained read %q: %v", data, err)
	}
	if _, err := readPrivateFile(root, name, 5); err == nil {
		t.Fatal("accepted an incomplete read")
	}
	if entries, err := os.ReadDir(active); err != nil || len(entries) != 0 {
		t.Fatal("unexpected output in replacement directory")
	}
	if entries, err := os.ReadDir(retained); err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatal("unexpected retained files")
	}
}
