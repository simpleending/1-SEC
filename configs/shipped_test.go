package configs

import (
	"bytes"
	"os"
	"regexp"
	"testing"
)

func TestUnchanged(t *testing.T) {
	file := bytes.ReplaceAll(shipped, []byte("\r\n"), []byte("\n"))
	// The rule of .github/package-sidecar-bundles.py, read from there.
	script, err := os.ReadFile("../.github/package-sidecar-bundles.py")
	if err != nil {
		t.Fatal(err)
	}
	rule := regexp.MustCompile(`RUST_ENABLED = rb"(.*)"`).FindSubmatch(script)
	if rule == nil {
		t.Fatal("the packaging rule moved")
	}
	enabled := regexp.MustCompile(string(bytes.ReplaceAll(rule[1], []byte(`(?=[ \t]*(?:\r?$|#))`), nil)))
	bundle := enabled.ReplaceAll(file, []byte("${1}true"))
	if bytes.Equal(bundle, file) {
		t.Fatal("the packaging rule changes nothing")
	}
	for name, data := range map[string][]byte{"plain": file, "Windows line ends": bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n")), "with Rust": bundle} {
		if !Unchanged(data) {
			t.Errorf("%s counts as changed", name)
		}
	}
	if Unchanged(bytes.Replace(file, []byte("port: 1780"), []byte("port: 1781"), 1)) || Unchanged(nil) {
		t.Error("a changed file counts as untouched")
	}
}

// An update of an archive copy replaces the program only. The untouched file
// of the release before must not count as settings of the person.
func TestFileOfTheReleaseBefore(t *testing.T) {
	for _, release := range []string{"0.7.1", "0.7.2"} {
		file, err := os.ReadFile("testdata/default-" + release + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		file = bytes.ReplaceAll(file, []byte("\r\n"), []byte("\n"))
		for name, data := range map[string][]byte{"plain": file, "Windows line ends": bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n")), "with Rust": withRust(file)} {
			if !Unchanged(data) {
				t.Errorf("%s, %s counts as changed", release, name)
			}
		}
		if Unchanged(append(file, "# mine\n"...)) {
			t.Errorf("%s: a changed file counts as untouched", release)
		}
	}
}
