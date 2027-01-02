package exposure

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	mitWords = "Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\n" +
		"The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\n" +
		"THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n"
	bsdHead = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n" +
		"   * Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.\n" +
		"   * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.\n"
	bsdName = "   * Neither the name of Example Inc. nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.\n"
	bsdEnd  = "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. " +
		"IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, " +
		"WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.\n"
	iscWords = "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.\n" +
		"THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.\n"
	apacheWords = "Licensed under the Apache License, Version 2.0 (the \"License\");\nyou may not use this file except in compliance with the License.\nYou may obtain a copy of the License at\n\n    http://www.apache.org/licenses/LICENSE-2.0\n\n" +
		"Unless required by applicable law or agreed to in writing, software\ndistributed under the License is distributed on an \"AS IS\" BASIS,\nWITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\nSee the License for the specific language governing permissions and\nlimitations under the License.\n"
)

func TestLicenseTexts(t *testing.T) {
	title := "The MIT License (MIT)\n\nCopyright (c) 2014 Somebody\n\n"
	for name, c := range map[string][2]string{
		"MIT":                  {title + mitWords, "MIT"},
		"in comment signs":     {"// " + strings.ReplaceAll(title+mitWords, "\n", "\n// "), "MIT"},
		"BSD with a name":      {"Copyright 2009 X\n\n" + bsdHead + bsdName + bsdEnd, "BSD-3-Clause"},
		"BSD":                  {"Copyright 2009 X\n\n" + bsdHead + bsdEnd, "BSD-2-Clause"},
		"ISC":                  {"ISC License\n" + iscWords, "ISC"},
		"notice of Apache":     {"Copyright 2021 X\n\n" + apacheWords, "Apache-2.0"},
		"two of them":          {title + mitWords + "\nParts:\n" + bsdHead + bsdName + bsdEnd, "BSD-3-Clause AND MIT"},
		"not for business":     {title + "For non-commercial use only.\n" + mitWords, ""},
		"a choice":             {title + "You may choose either of these:\n" + mitWords + apacheWords, ""},
		"more terms":           {title + mitWords + strings.Repeat("Somebody else wrote these words as well. ", 20), ""},
		"one word changed":     {strings.Replace(title+mitWords, "sublicense", "rent", 1), ""},
		"no sale":              {strings.Replace(title+mitWords, ", and/or sell copies", " copies", 1), ""},
		"a fourth BSD rule":    {bsdHead + "All advertising must name us.\n" + bsdName + bsdEnd, ""},
		"another BSD rule":     {bsdHead + strings.Replace(bsdName, "may be used", "may be used for commercial work and may be used", 1) + bsdEnd, ""},
		"only the name":        {"MIT License", ""},
		"nothing":              {"", ""},
		"cut off":              {(title + mitWords)[:400], ""},
		"the same one twice":   {title + mitWords + "Copyright 2015 Y\n" + mitWords, "MIT"},
		"far too much of text": {title + mitWords + strings.Repeat("x ", maxLicenseText), ""},
	} {
		if got := textLicense(c[0]); got != c[1] {
			t.Errorf("%s: %q, want %q", name, got, c[1])
		}
	}
}

func TestLicenseNames(t *testing.T) {
	for text, want := range map[string]string{
		"MIT License": "MIT", "The Apache Software License, Version 2.0": "Apache-2.0", "Apache 2.0": "Apache-2.0", "BSD 3-Clause": "BSD-3-Clause", "3-Clause BSD License": "BSD-3-Clause",
		"GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later", "GNU General Public License v3 (GPLv3)": "GPL-3.0-only", "Eclipse Public License - v 2.0": "EPL-2.0", "MIT OR Apache-2.0": "MIT OR Apache-2.0", "MIT/Apache-2.0": "MIT OR Apache-2.0", "Apache-2.0 / MIT": "Apache-2.0 OR MIT", "MIT/Apache-2.0 AND BSD-2-Clause": "",
		"BSD": "", "BSD License": "", "Apache": "", "Apache Software License": "", "GPL": "", "MIT OR GPL": "", "Public Domain": "", "": "", "see LICENSE": "", "LicenseRef-Own": "LicenseRef-Own", "Apachev2 or later or GPLv2": "",
	} {
		got := ""
		if l := readLicense(text); l != nil {
			got = l.String()
		}
		if got != want {
			t.Errorf("%q is %q, want %q", text, got, want)
		}
	}
	for address, want := range map[string]string{
		"https://www.apache.org/licenses/LICENSE-2.0.txt": "Apache-2.0", "http://opensource.org/licenses/MIT": "MIT", "https://licenses.nuget.org/MIT": "MIT", "https://licenses.nuget.org/(MIT%20OR%20Apache-2.0)": "MIT OR Apache-2.0",
		"https://www.eclipse.org/legal/epl-v20.html": "EPL-2.0", "https://example.test/MIT": "", "https://aka.ms/deprecateLicenseUrl": "", "file:///opensource.org/licenses/MIT": "", "%": "",
	} {
		if got := licenseAddress(address); got != want {
			t.Errorf("%s is %q, want %q", address, got, want)
		}
	}
}

func writeAll(t *testing.T, base string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		full := filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstalledLicenses(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	lock := func(names ...string) string {
		out := "# yarn lockfile v1\n"
		for _, n := range names {
			out += fmt.Sprintf("\n%q:\n  version \"1.0.0\"\n", n+"@^1.0.0")
		}
		return out
	}
	python := func(name, more string) string {
		return "Metadata-Version: 2.1\nName: " + name + "\nVersion: 1.0\n" + more + "\nLicense: not a field\n"
	}
	const site = ".venv/lib/python3.12/site-packages/"
	writeAll(t, dir, map[string]string{
		"yarn.lock":                   lock("a", "@s/b", "old", "deep", "text", "other", "missing", "proprietary"),
		"node_modules/a/package.json": `{"name":"a","version":"1.0.0","license":"MIT"}`,
		"node_modules/a/node_modules/deep/package.json":         `{"name":"deep","version":"1.0.0","license":"(MIT OR Apache-2.0)"}`,
		"node_modules/.pnpm/b@1/node_modules/@s/b/package.json": `{"name":"@s/b","version":"1.0.0","license":"ISC"}`,
		"node_modules/old/package.json":                         `{"name":"old","version":"1.0.0","licenses":[{"type":"MIT"},{"type":"GPL-2.0"}]}`,
		"node_modules/text/package.json":                        `{"name":"text","version":"1.0.0","license":"SEE LICENSE IN LICENSE"}`,
		"node_modules/text/LICENSE":                             "Copyright X\n" + mitWords,
		"node_modules/other/package.json":                       `{"name":"other","version":"2.0.0","license":"MIT"}`,
		"node_modules/proprietary/package.json":                 `{"name":"proprietary","version":"1.0.0","license":"SEE LICENSE IN EULA"}`,
		"requirements.txt":                                      "one==1.0\ntwo==1.0\nthree==1.0\nfour==1.0\nfive==1.0\n",
		site + "one-1.0.dist-info/METADATA":                     python("one", "License-Expression: BSD-3-Clause\n"),
		site + "two-1.0.dist-info/METADATA":                     python("Two", "License: UNKNOWN\nClassifier: License :: OSI Approved :: MIT License\n"),
		site + "three-1.0.dist-info/METADATA":                   python("three", "License: BSD\nClassifier: License :: OSI Approved :: BSD License\n"),
		site + "three-1.0.dist-info/licenses/LICENSE.txt":       bsdHead + bsdName + bsdEnd,
		site + "four-1.0.dist-info/METADATA":                    python("four", "License: Copyright X\n        "+strings.ReplaceAll(strings.TrimSpace(mitWords), "\n", "\n        ")+"\n"),
		site + "five-1.0.dist-info/METADATA":                    python("five", "Classifier: License :: OSI Approved :: BSD License\n"),
		"go.mod":                                                "module x\n\ngo 1.24.1\n\nrequire (\n\tgithub.com/Up/per v1.0.0\n\texample.com/vendored v1.1.0\n\texample.com/gone v1.0.0\n\texample.com/mixed v1.0.0\n)\n",
		"vendor/modules.txt":                                    "# example.com/vendored v1.1.0\n## explicit\nexample.com/vendored\n# example.com/gone v0.9.0\n",
		"vendor/example.com/vendored/COPYING":                   bsdHead + bsdEnd,
		"vendor/example.com/gone/LICENSE":                       mitWords,
		"Cargo.lock":                                            "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"filed\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		"packages.lock.json":                                    `{"version":1,"dependencies":{"net8.0":{"Some.Lib":{"type":"Direct","resolved":"2.0.0"},"Filed.Lib":{"type":"Direct","resolved":"1.0.0"},"Linked":{"type":"Direct","resolved":"1.0.0"}}}}`,
		"gradle.lockfile":                                       "# This is a Gradle generated file\norg.x:child:1.0=runtimeClasspath\norg.x:both:2.0=runtimeClasspath\norg.x:bare:1.0=runtimeClasspath\n",
	})
	writeAll(t, home, map[string]string{
		"go/github.com/!up/per@v1.0.0/LICENSE":     "Copyright X\n" + apacheWords,
		"go/example.com/mixed@v1.0.0/LICENSE":      mitWords,
		"go/example.com/mixed@v1.0.0/LICENSE.docs": "Some other words.",
		"cargo/index-1/serde-1.0.0/Cargo.toml":     "[dependencies]\nlicense = \"no\"\n[package]\nname = \"serde\"\nlicense = \"MIT OR Apache-2.0\"\n[package.metadata]\nlicense = \"no\"\n",
		"cargo/index-1/filed-0.1.0/Cargo.toml":     "[package]\nname = \"filed\"\nlicense-file = \"LICENSE\"\n",
		"cargo/index-1/filed-0.1.0/LICENSE":        iscWords,
		"nuget/some.lib/2.0.0/some.lib.nuspec":     `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><license type="expression">MIT</license><licenseUrl>https://licenses.nuget.org/MIT</licenseUrl></metadata></package>`,
		"nuget/filed.lib/1.0.0/filed.lib.nuspec":   `<package><metadata><license type="file">LICENSE.txt</license><licenseUrl>https://aka.ms/deprecateLicenseUrl</licenseUrl></metadata></package>`,
		"nuget/filed.lib/1.0.0/LICENSE.txt":        mitWords,
		"nuget/linked/1.0.0/linked.nuspec":         `<package><metadata><licenseUrl>https://example.test/terms</licenseUrl></metadata></package>`,
		"maven/org/x/child/1.0/child-1.0.pom":      `<project><parent><groupId>org.x</groupId><artifactId>top</artifactId><version>7</version></parent></project>`,
		"maven/org/x/top/7/top-7.pom":              `<project><licenses><license><name>Apache License, Version 2.0</name><url>https://www.apache.org/licenses/LICENSE-2.0</url></license></licenses></project>`,
		"gradle/org.x/both/2.0/abc/both-2.0.pom":   `<project><licenses><license><name>EPL-2.0</name></license><license><name>Some</name><url>https://opensource.org/licenses/MIT</url></license></licenses></project>`,
		"maven/org/x/bare/1.0/bare-1.0.pom":        `<project><licenses><license><name>BSD</name></license></licenses></project>`,
	})
	p, err := ScanProject(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.addLicenses(dir, stores{goModules: filepath.Join(home, "go"), cargo: filepath.Join(home, "cargo"), nuget: filepath.Join(home, "nuget"), maven: filepath.Join(home, "maven"), gradle: filepath.Join(home, "gradle")})
	got := map[string]string{}
	for _, pkg := range p.Packages {
		if l := readLicense(pkg.License); l != nil {
			got[pkg.Name] = l.String()
		} else {
			got[pkg.Name] = "? " + pkg.License
		}
	}
	for name, want := range map[string]string{
		"a": "MIT", "@s/b": "ISC", "deep": "MIT OR Apache-2.0", "old": "MIT OR GPL-2.0-only", "text": "MIT", "other": "? ", "missing": "? ", "proprietary": "? SEE LICENSE IN EULA",
		"one": "BSD-3-Clause", "two": "MIT", "three": "BSD-3-Clause", "four": "MIT", "five": "? BSD License",
		"github.com/Up/per": "Apache-2.0", "example.com/vendored": "BSD-2-Clause", "example.com/gone": "? ", "example.com/mixed": "? ", "stdlib": "BSD-3-Clause",
		"serde": "MIT OR Apache-2.0", "filed": "ISC", "some.lib": "MIT", "filed.lib": "MIT", "linked": "? see https://example.test/terms",
		"org.x:child": "Apache-2.0", "org.x:both": "EPL-2.0 OR MIT", "org.x:bare": "? BSD",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	counts := p.CountLicenses()
	if last := counts[len(counts)-1]; last.License != "" || last.Packages != 8 {
		t.Errorf("unknown ones: %+v", last)
	}
	issues := p.CheckLicenses([]string{"MIT", "Apache 2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC"})
	if len(issues) != 0 {
		t.Errorf("%+v", issues)
	}
	if issues = p.CheckLicenses([]string{"MIT"}); len(issues) < 5 {
		t.Errorf("%+v", issues)
	}
}

func TestAskForLicenses(t *testing.T) {
	crate := func(name, text string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		for _, f := range [][2]string{{name + "/.cargo_vcs_info.json", "{}"}, {name + "/sub/Cargo.toml", "[package]\nlicense = \"no\"\n"}, {name + "/Cargo.toml", text}} {
			_ = w.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg})
			_, _ = w.Write([]byte(f[1]))
		}
		_ = w.Close()
		_ = z.Close()
		return b.Bytes()
	}
	var mu sync.Mutex
	asked := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		mu.Lock()
		asked[path]++
		mu.Unlock()
		switch path {
		case "/@s%2fa/1.0.0":
			fmt.Fprint(w, `{"name":"@s/a","version":"1.0.0","license":"MIT"}`)
		case "/pypi/p/1.0/json":
			fmt.Fprint(w, `{"info":{"license_expression":null,"license":null,"classifiers":["License :: OSI Approved :: MIT License"]}}`)
		case "/pypi/words/1.0/json":
			fmt.Fprint(w, `{"info":{"license":"BSD"}}`)
		case "/api/v2/rubygems/g/versions/1.0.json":
			fmt.Fprint(w, `{"licenses":["MIT","GPL-2.0"]}`)
		case "/crates/c/c-1.0.0.crate":
			_, _ = w.Write(crate("c-1.0.0", "[package]\nlicense = \"MIT/Apache-2.0\"\n"))
		case "/crates/broken/broken-1.0.0.crate":
			fmt.Fprint(w, "no archive")
		case "/v3-flatcontainer/n/1.0.0/n.nuspec":
			fmt.Fprint(w, `<package><metadata><license type="expression">Apache-2.0</license></metadata></package>`)
		case "/maven2/org/x/one/1/one-1.pom", "/maven2/org/x/two/1/two-1.pom":
			fmt.Fprint(w, `<project><parent><groupId>org.x</groupId><artifactId>top</artifactId><version>1</version></parent></project>`)
		case "/maven2/org/x/top/1/top-1.pom":
			fmt.Fprint(w, `<project><licenses><license><name>x</name><url>http://www.apache.org/licenses/LICENSE-2.0.txt</url></license></licenses></project>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	r := NewRegistries()
	r.npm, r.pypi, r.gems, r.crates, r.nuget, r.maven = server.URL, server.URL, server.URL, server.URL, server.URL, server.URL
	r.client.Transport = server.Client().Transport
	p := &Project{}
	for _, c := range [][4]string{
		{"npm", "@s/a", "1.0.0"}, {"npm", "known", "1.0.0", "ISC"}, {"npm", "gone", "1.0.0"}, {"npm", "../x", "1.0.0"}, {"pypi", "p", "1.0"}, {"pypi", "words", "1.0"}, {"rubygems", "g", "1.0"},
		{"crates.io", "c", "1.0.0"}, {"crates.io", "broken", "1.0.0"}, {"nuget", "n", "1.0.0+build"}, {"maven", "org.x:one", "1"}, {"maven", "org.x:two", "1"}, {"maven", "org..x:two", "1"}, {"go", "example.com/a", "v1.0.0"},
	} {
		p.Packages = append(p.Packages, Package{Component: Component{Scope: c[0], Name: c[1], Version: c[2]}, License: c[3]})
	}
	p.Packages = append(p.Packages, Package{Component: Component{Scope: "npm", Name: "inside", Version: "1.0.0"}, Registry: "npm.corp.example"})
	p.AskLicenses(context.Background(), r)
	var got []string
	for _, pkg := range p.Packages {
		got = append(got, pkg.Name+"="+pkg.License)
	}
	want := "@s/a=MIT known=ISC gone= ../x= p=MIT words=BSD g=MIT, GPL-2.0 c=MIT OR Apache-2.0 broken= n=Apache-2.0 org.x:one=Apache-2.0 org.x:two=Apache-2.0 org..x:two= example.com/a= inside="
	if text := strings.Join(got, " "); text != want {
		t.Errorf("%s\nwant %s", text, want)
	}
	notes := ""
	for _, u := range p.Unchecked {
		notes += u.Reason + "\n"
	}
	for _, part := range []string{"the licence of 1 releases is not known, because the public registry does not have them", "npm gone", "cannot be read): crates.io broken", "unusual): npm ../x 1.0.0, Maven org..x:two 1", "a registry of your own"} {
		if !strings.Contains(notes, part) {
			t.Errorf("%q is missing in:\n%s", part, notes)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if asked["/known/1.0.0"]+asked["/inside/1.0.0"] > 0 || asked["/maven2/org/x/top/1/top-1.pom"] > 2 {
		t.Error(asked)
	}
}
