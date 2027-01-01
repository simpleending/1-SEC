package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/1sec-project/1sec/internal/core"
)

func TestOnlyAdministratorsChange(t *testing.T) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := onlyAdministratorsChange(filepath.Join(programs, "not-there.exe")); err != nil {
		t.Errorf("Program Files: %v", err)
	}
	if err := onlyAdministratorsChange(`C:\Users\Public`); err == nil {
		t.Error("everybody can write to the public folder")
	}
}

func TestClosedFolder(t *testing.T) {
	if !isAdministrator() {
		t.Skip("needs administrator rights")
	}
	dir := filepath.Join(t.TempDir(), "1-SEC")
	for range 2 { // new, and there already
		if err := closedFolder(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := onlyAdministratorsChange(dir); err != nil {
		t.Error(err)
	}
	private := filepath.Join(dir, "data")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := core.RestrictPrivatePath(private, true); err != nil {
		t.Fatal(err)
	}
	if err := openForRemoval(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Error(err)
	}
}
