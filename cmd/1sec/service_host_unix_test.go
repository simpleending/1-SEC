//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOnlyAdministratorsChange(t *testing.T) {
	if err := onlyAdministratorsChange("/usr/bin/not-there"); err != nil {
		t.Errorf("/usr/bin: %v", err)
	}
	dir := t.TempDir()
	if err := onlyAdministratorsChange(filepath.Join(dir, "1sec")); err == nil && os.Geteuid() != 0 {
		t.Error("my own folder counts as closed")
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := onlyAdministratorsChange(filepath.Join(dir, "1sec")); err == nil {
		t.Error("a folder that everybody can change counts as closed")
	}
}

func TestClosedFolderRefusesALink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := closedFolder(link); err == nil {
		t.Error("a link was accepted")
	}
}
