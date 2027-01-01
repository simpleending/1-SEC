package core

import (
	"os"
	"path/filepath"
	"testing"
)

// YAML reads 2027-03-01 as a date and "2027-03-01" as text. Both must work.
func TestWebExceptionsFromAConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "1sec.yaml")
	text := "modules:\n  injection_shield:\n    enabled: true\n    settings:\n      exceptions:\n" +
		"        - {path: /a, parameter: q, rules: [xss], until: 2027-03-01, reason: an editor page}\n" +
		"        - {path: /b/*, parameter: q, rules: [xss], until: \"2027-03-01\", reason: an editor page}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ReadWebExceptions(cfg.GetModuleSettings("injection_shield"), []string{"xss"}, true)
	if err != nil {
		t.Fatal(err)
	}
	rows := x.Status()
	if len(rows) != 2 || rows[0].Until != "2027-03-01" || rows[1].Until != "2027-03-01" || rows[1].Path != "/b/*" {
		t.Errorf("%+v", rows)
	}
}

func TestPlainWebPath(t *testing.T) {
	for raw, want := range map[string]string{
		"/a/b?x=1": "/a/b", "/a%20b": "/a b", "/a/": "/a/", "https://shop.example/a?b": "/a", "/": "/",
		"/a/../b": "", "/a//b": "", "/a/%2e%2e/b": "", "/a%2fb": "", "/a;x=1/b": "", "/a%255cb": "", `/a\b`: "", "a/b": "", "/a%00": "", "/%zz": "",
	} {
		if got, ok := PlainWebPath(raw); got != want || ok != (want != "") {
			t.Errorf("%q: %q, %v", raw, got, ok)
		}
	}
}
