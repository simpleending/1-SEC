package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RestrictPrivatePath(path, false); err != nil {
			t.Fatal(err)
		}
	}
	for text, want := range map[string]string{"abcdef": "abcdef", "abcdef\n": "abcdef", "abcdef\r\n": "abcdef", "abcdefgh\r\n": "abcdefgh", "": "", "\n": "", "abcdefghi": "", "abcdefghijklmnopq": ""} {
		write(text)
		if got, err := ReadSecretFile(path, 8); string(got) != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", text, got, err)
		}
	}
	write("abcdef")
	openToAll(t, path)
	if got, err := ReadSecretFile(path, 8); got != nil || !errors.Is(err, ErrSecretFileOpen) {
		t.Errorf("open to others: %q %v", got, err)
	}
	if _, err := ReadSecretFile(filepath.Dir(path), 8); err == nil {
		t.Error("a folder is no key")
	}
	if _, err := ReadSecretFile(path+"-missing", 8); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	write("abcdef")
	link := path + "-link"
	if err := os.Symlink(path, link); err == nil {
		if _, err := ReadSecretFile(link, 8); err == nil {
			t.Error("a link was followed")
		}
	}
}
