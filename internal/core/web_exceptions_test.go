package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
		"https://shop.example?b": "/", "/a.php/://x/posts/new": "", "/a?next=https://x/b": "/a", "ftp://x/a": "", "/a#/../b": "", "/a%23b": "/a#b", "/a%c0%ae": "",
	} {
		if got, ok := PlainWebPath(raw); got != want || ok != (want != "") {
			t.Errorf("%q: %q, %v", raw, got, ok)
		}
	}
}

func TestBlocksHoldInEverySpelling(t *testing.T) {
	cfg := WebDoorConfig{Block: []WebDoorBlock{{Path: "/shop/*"}, {Path: "/login"}, {Path: "/index.php"}, {Path: "/"}}}
	for raw, want := range map[string]bool{
		"/shop": true, "/shop/": true, "/shop/x": true, "/Shop/x": true, "/SHOP": true, "/shop./x": true, "/shop%20/x": true, "/shop.json": true, "/shop/://h/public": true, "HTTPS://h/shop/x": true, "/ſhop": true,
		"/login": true, "/login/": true, "/LOGIN": true, "/login/x": true, "/login.": true, "/login.json?a": true, "/index.php": true, "/index.php/x": true, "/index.php::$DATA": true, "/": true, "/?a=b": true,
		"/a/..%2fb": true, "//b": true, "/b;x": true, "": true, // could be any page
		"/shopping": false, "/shop-help": false, "/logins": false, "/b/shop": false, "/index.phpx": false, "/b": false, "/b.json": false,
	} {
		if got := cfg.Guards(raw); got != want {
			t.Errorf("%q: %v", raw, got)
		}
	}
	if (WebDoorConfig{}).Guards("//b") || !(WebDoorConfig{Block: []WebDoorBlock{{Path: "/*"}}}).Guards("/b") {
		t.Error("without a block nothing is guarded, and /* guards everything")
	}
}

// An exception is a hole, so it holds for exactly the page that the owner wrote.
func TestExceptionsDoNotReachOtherPages(t *testing.T) {
	x, err := ReadWebExceptions(map[string]any{"exceptions": []any{
		map[string]any{"path": "/posts/new", "parameter": "q", "rules": []any{"xss"}, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "an editor page"},
		map[string]any{"path": "/wiki/*", "parameter": "q", "rules": []any{"xss"}, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "an editor page"}}}, []string{"xss"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]int{
		"/posts/new": 1, "/posts/new?a=b": 1, "https://h/posts/new": 1, "/wiki/a": 1,
		"/a.php/://x/posts/new": 0, "/a.php/://x/wiki/a": 0, "/Posts/new": 0, "/posts/new/": 0, "/posts/new/x": 0, "/posts/new.json": 0, "/posts/new#/../a": 0, "/wiki": 1, "/wikis": 0, "/wiki/..%2fa": 0, "x://h/posts/new": 0,
	} {
		if got := len(x.For(raw)); got != want {
			t.Errorf("%q: %d exceptions", raw, got)
		}
	}
}
