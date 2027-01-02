package exposure

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func goRecord(id, module, imports string) string {
	return `{"id":"` + id + `","modified":"2026-12-01T00:00:00Z","summary":"x","affected":[{"package":{"ecosystem":"Go","name":"` + module + `"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.9.0"}]}],"ecosystem_specific":{"imports":` + imports + `}}]}`
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func usesOf(t *testing.T, d *PublicData, dir string, exclude ...string) map[string]string {
	t.Helper()
	p, err := ScanProject(dir, exclude)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Match(d, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before := len(r.Findings)
	if err := r.AddUses(dir, exclude); err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != before {
		t.Error("the number of findings changed")
	}
	out := map[string]string{}
	for _, f := range r.Findings {
		text := "nothing"
		if f.Use != nil {
			text = strings.TrimSpace(f.Use.State + " " + strings.Join(f.Use.Places, ",") + " " + strings.Join(f.Use.Functions, ","))
		}
		out[f.ID] = text
	}
	return out
}

func TestUsesInGo(t *testing.T) {
	d := dataServer(t, map[string][]byte{"/kev": []byte(kevText), "/Go/all.zip": zipOf(t,
		goRecord("GO-2026-0001", "example.org/net", `[{"path":"example.org/net/html","symbols":["Parse","Node.Walk"]}]`),
		goRecord("GO-2026-0002", "example.org/net", `[{"path":"example.org/net/http2","symbols":["Serve"]}]`),
		goRecord("GO-2026-0003", "example.org/go-yaml.v3", `[{"path":"example.org/go-yaml.v3","symbols":["Decoder.Decode"]}]`),
		goRecord("GO-2026-0004", "example.org/net/extra", `[{"path":"example.org/net/extra"}]`),
		goRecord("GO-2026-0005", "example.org/far", `"another form"`),
		goRecord("GO-2026-0006", "stdlib", `[{"path":"net/textproto","symbols":["NewReader"]}]`),
		goRecord("GO-2026-0007", "stdlib", `[{"path":"archive/tar"}]`),
	)})
	if err := d.Update(t.Context(), []string{"Go", "KEV"}); err != nil {
		t.Fatal(err)
	}
	dir := writeTree(t, map[string]string{
		"go.mod":             "module shop\n\ngo 1.8.0\n\nrequire (\n\texample.org/net v1.0.0\n\texample.org/net/extra v1.0.0\n\texample.org/go-yaml.v3 v1.0.0\n\texample.org/far v1.0.0\n)\n",
		"main.go":            "package main\n\nimport (\n\t\"example.org/net/html\"\n\tconf \"example.org/go-yaml.v3\"\n\t\"net/textproto\"\n)\n\nfunc main() {\n\thtml.Parse(nil)\n\tconf.NewDecoder(nil)\n\ttextproto.NewReader(nil)\n}\n",
		"old/broken.go":      "package old\n\nimport \"example.org/net/extra\"\n\nfunc {\n",
		"vendor/x/x.go":      "package x\n\nimport \"example.org/far\"\n",
		"examples/shop/a.go": "package shop\n\nimport \"example.org/far\"\n",
	})
	got := usesOf(t, d, dir, "examples")
	for id, want := range map[string]string{
		"GO-2026-0001": "weak_function main.go:10 html.Parse", "GO-2026-0002": "other_parts main.go:4", "GO-2026-0003": "imported main.go:5",
		"GO-2026-0004": "imported old/broken.go:3", "GO-2026-0005": "no_import_seen", "GO-2026-0006": "weak_function main.go:12 textproto.NewReader", "GO-2026-0007": "no_import_seen",
	} {
		if got[id] != want {
			t.Errorf("%s: %q, want %q", id, got[id], want)
		}
	}
}

func TestUsesInOtherLanguages(t *testing.T) {
	d := dataServer(t, map[string][]byte{"/kev": []byte(kevText),
		"/npm/all.zip":       npmRecords(t),
		"/PyPI/all.zip":      zipOf(t, osvText("GHSA-hhhh-hhhh-hhhh", "PyPI", "pyyaml", `{"introduced":"0"}`, ""), osvText("GHSA-jjjj-jjjj-jjjj", "PyPI", "some-tool", `{"introduced":"0"}`, "")),
		"/crates.io/all.zip": zipOf(t, `{"id":"RUSTSEC-2026-0001","modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"crates.io","name":"fast-thing"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"ecosystem_specific":{"affects":{"functions":[]}}}]}`),
	})
	if err := d.Update(t.Context(), []string{"npm", "PyPI", "crates.io", "KEV"}); err != nil {
		t.Fatal(err)
	}
	dir := writeTree(t, map[string]string{
		"web/package-lock.json":     npmLock,
		"web/src/app.ts":            "// import x from 'two'\nimport { a } from \"one/sub\";\nconst b = await import('odd');\nimport './two';\n",
		"other/index.js":            "require('two')\n",
		"web/node_modules/two/a.js": "require('evil')\n",
		"requirements/prod.txt":     "pyyaml==5.0\nsome-tool==1.0\n",
		"shop/main.py":              "# import some_tool\nimport os, yaml as y\n",
		"Cargo.lock":                "version = 3\n\n[[package]]\nname = \"fast-thing\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		"src/main.rs":               "use std::{\n    fast_thing::X,\n};\nuse fast_thing as quick;\n",
	})
	got := usesOf(t, d, dir)
	for id, want := range map[string]string{
		"CVE-2026-0001": "imported web/src/app.ts:2", "CVE-2026-0002": "no_import_seen", "GHSA-ffff-ffff-ffff": "imported web/src/app.ts:3", "MAL-2026-1": "no_import_seen",
		"GHSA-hhhh-hhhh-hhhh": "imported shop/main.py:2", "GHSA-jjjj-jjjj-jjjj": "no_import_seen", "RUSTSEC-2026-0001": "imported src/main.rs:4",
	} {
		if got[id] != want {
			t.Errorf("%s: %q, want %q", id, got[id], want)
		}
	}
	// A lock file alone has no source to look at.
	p, err := ScanProject(filepath.Join(dir, "web", "package-lock.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Match(d, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.AddUses(filepath.Join(dir, "web", "package-lock.json"), nil); err == nil {
		t.Error("one file was taken for a folder")
	}
}

// In a packed file many imports stand in one line.
func TestImportsInOneLine(t *testing.T) {
	s := &sources{wanted: map[string]map[string]bool{"npm": {"one": true, "two": true, "three": true}}, mentions: map[string][]mention{}}
	s.textFile("npm", "a.js", []byte("a;import 'one';b;import 'two'\n// import 'three'; import 'three'\nimport 'three'\n"))
	var got []string
	for _, m := range s.mentions["npm"] {
		got = append(got, fmt.Sprint(m.name, m.line))
	}
	if strings.Join(got, " ") != "one1 two1 three3" {
		t.Error(got)
	}
}

func TestNamesInsideRustPaths(t *testing.T) {
	for text, want := range map[string]bool{
		"use std::": true, "use std::{io, ": true, "use std::{\n    io::{self, Read},\n    ": true, "let x = list.": true, "Vec<u8>::": true,
		"use ": false, "use ::": false, "use {std::io, ": false, "use std::{io};\nuse ": false, "fn main() {\n    ": false, "for x in 0..": false, "": false,
	} {
		if got := insideRustPath([]byte(text)); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

func TestGoImportsOfOddRecords(t *testing.T) {
	for _, raw := range []string{"", "null", `"x"`, `[{"path":5}]`, `[{"path":"a b"}]`, `{"path":"a"}`} {
		if got := goImports(json.RawMessage(raw)); len(got) != 0 {
			t.Errorf("%s: %+v", raw, got)
		}
	}
	if got := goImports(json.RawMessage(`[{"path":"a/b","symbols":["C","d e"],"goos":["linux"]}]`)); len(got) != 1 || len(got[0].Symbols) != 1 {
		t.Errorf("%+v", got)
	}
}
