package exposure

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestLicenseExpressions(t *testing.T) {
	list := map[string]bool{"mit": true, "apache-2.0": true, "gpl-2.0-only with classpath-exception-2.0": true}
	for _, c := range []struct {
		text, want string
		allowed    bool
	}{
		{"MIT", "MIT", true}, {"mit", "MIT", true}, {"GPL-2.0", "GPL-2.0-only", false}, {"GPL-2.0+", "GPL-2.0-or-later", false},
		{"(MIT OR GPL-3.0-only)", "MIT OR GPL-3.0-only", true}, {"MIT AND GPL-3.0-only", "MIT AND GPL-3.0-only", false}, {"MIT/Apache-2.0", "MIT OR Apache-2.0", true},
		{"GPL-3.0-only OR MIT AND BSD-3-Clause", "GPL-3.0-only OR (MIT AND BSD-3-Clause)", false}, {"(GPL-3.0-only OR MIT) AND Apache-2.0", "(GPL-3.0-only OR MIT) AND Apache-2.0", true},
		{"Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception", true}, {"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", true},
		{"UNLICENSED", "UNLICENSED", false}, {"LicenseRef-Own", "LicenseRef-Own", false},
	} {
		l := parseLicense(c.text)
		if l == nil || l.String() != c.want || l.allowed(list) != c.allowed {
			t.Errorf("%q is %v, want %q %v", c.text, l, c.want, c.allowed)
		}
	}
	for _, text := range []string{"", "MIT OR", "OR MIT", "(MIT", "MIT)", "MIT License", "SEE LICENSE IN LICENSE.txt", "MIT WITH", "AND", "see https://x.test/y", strings.Repeat("(", 100) + "MIT" + strings.Repeat(")", 100)} {
		if l := parseLicense(text); l != nil {
			t.Errorf("%q was read as %v", text, l)
		}
	}
}

func TestPackageURLsReadBack(t *testing.T) {
	for _, c := range []Component{
		{Scope: "npm", Name: "@s/a", Version: "1.0.0-rc.1+build"}, {Scope: "pypi", Name: "foo-bar", Version: "1!2.0+local"}, {Scope: "go", Name: "github.com/X/y", Version: "v2.0.0+incompatible"},
		{Scope: "maven", Name: "org.x:y", Version: "1.0"}, {Scope: "nuget", Name: "newtonsoft.json", Version: "13.0.1"}, {Scope: "packagist", Name: "x/y", Version: "v1"}, {Scope: "crates.io", Name: "a_b", Version: "1.0.0"},
		{Scope: "rubygems", Name: "rails", Version: "7.0"}, {Scope: "debian:12", Name: "libssl3", Version: "3.0.11-1~deb12u2", Arch: "amd64", Source: "openssl", SourceVersion: "3.0.11-1"},
		{Scope: "debian:12", Name: "libstdc++6", Version: "1:12.2.0-14", Arch: "amd64", Source: "gcc-12"}, {Scope: "ubuntu:24.04", Name: "bash", Version: "5.2"}, {Scope: "alpine:3.20", Name: "musl", Version: "1.2.5-r0", Arch: "x86_64"},
	} {
		got, ok := parsePURL(c.purl())
		if !ok || got != c {
			t.Errorf("%s gives %+v, want %+v", c.purl(), got, c)
		}
	}
	if u := (Component{Scope: "windows:x", Name: "y"}).purl(); u != "" {
		t.Error(u)
	}
}

func sbomProject(t *testing.T) *Project {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{
		"node_modules/a":{"version":"1.0.0","license":"MIT","integrity":"sha512-` + strings.Repeat("A", 86) + `=="},"node_modules/b":{"version":"2.0.0","dev":true,"license":"GPL-2.0 OR Own-1"},
		"node_modules/c":{"version":"3.0.0","license":"Own-1"},"node_modules/d":{"version":"4.0.0","license":"SEE LICENSE IN x"},"node_modules/e":{"version":"5.0.0"}}}`,
		"Gemfile.lock": "GEM\n  specs:\n    r (1.0)\n", "pom.xml": `<project><dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId><version>1</version></dependency></dependencies></project>`})
	p, err := ScanProject(dir, nil)
	if err != nil || len(p.Packages) != 7 {
		t.Fatalf("%+v %v", p, err)
	}
	return p
}

// What is written can be read again with the same packages and licences.
func TestSBOMsReadBack(t *testing.T) {
	p := sbomProject(t)
	for _, format := range []string{SBOMCycloneDX, SBOMSPDX} {
		var b bytes.Buffer
		if err := p.WriteSBOM(&b, format, "0.0.1", scanDay); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b.Bytes(), []byte("null")) {
			t.Errorf("%s has an empty value: %s", format, b.String())
		}
		v := &inventory{anyRegistry: true}
		read := v.cycloneDX
		if format == SBOMSPDX {
			read = v.spdx
		}
		if err := read(b.Bytes()); err != nil {
			t.Fatal(err)
		}
		_ = v.finish()
		if len(v.components) != len(p.Packages) {
			t.Errorf("%s: %d packages, want %d", format, len(v.components), len(p.Packages))
		}
		for i := range p.Packages {
			if f, ok := v.facts[p.Packages[i].Component]; !ok {
				t.Errorf("%s: %+v is missing", format, p.Packages[i].Component)
			} else if p.Packages[i].Name == "a" && f.license != "MIT" {
				t.Errorf("%s: the licence is %q", format, f.license)
			}
		}
		if format == SBOMSPDX {
			var doc struct {
				Other []struct {
					ID string `json:"licenseId"`
				} `json:"hasExtractedLicensingInfos"`
			}
			if json.Unmarshal(b.Bytes(), &doc) != nil || len(doc.Other) != 1 || doc.Other[0].ID != "LicenseRef-Own-1" || !strings.Contains(b.String(), `"GPL-2.0-only OR LicenseRef-Own-1"`) {
				t.Error(b.String())
			}
		}
	}
	if p.WriteSBOM(&bytes.Buffer{}, "xml", "", scanDay) == nil {
		t.Error("an unknown form was written")
	}
}

func TestLicenseList(t *testing.T) {
	p := sbomProject(t)
	before := len(p.Unchecked)
	issues := p.CheckLicenses([]string{"mit", "GPL-2.0"})
	if len(issues) != 1 || issues[0].Name != "c" {
		t.Errorf("%+v", issues)
	}
	// Three packages name no licence, and one says it in words.
	if new := p.Unchecked[before:]; len(new) != 2 || !strings.HasPrefix(new[0].Reason, "3 ") || !strings.HasPrefix(new[1].Reason, "1 ") {
		t.Error(new)
	}
}
