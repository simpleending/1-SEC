package exposure

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5"  // #nosec G501 -- as dpkg does
	"crypto/sha1" // #nosec G505 -- as apk does
	"debug/buildinfo"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

type tarFile struct{ name, text, link string }

func tarOf(t testing.TB, files ...tarFile) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.text)), Typeflag: tar.TypeReg}
		if kind, to, ok := strings.Cut(f.link, " "); ok {
			h.Linkname, h.Typeflag = to, map[string]byte{"hard": tar.TypeLink, "soft": tar.TypeSymlink}[kind]
		}
		if strings.HasSuffix(f.name, "/") {
			h.Typeflag = tar.TypeDir
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(f.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// savedImage writes what "docker save" writes.
func savedImage(t testing.TB, layers ...[]byte) string {
	t.Helper()
	config := strings.Repeat("ab", 32)
	files := []tarFile{{name: "blobs/sha256/" + config, text: "{}"}}
	var names []string
	for i, l := range layers {
		name := fmt.Sprintf("blobs/sha256/%064d", i)
		names = append(names, `"`+name+`"`)
		files = append(files, tarFile{name: name, text: string(l)})
	}
	files = append(files, tarFile{name: "manifest.json", text: `[{"Config":"blobs/sha256/` + config + `","RepoTags":["x:1"],"Layers":[` + strings.Join(names, ",") + `]}]`})
	return tarFileAt(t, tarOf(t, files...))
}

func tarFileAt(t testing.TB, data []byte) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(target, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return target
}

func packageText(p *Project) string {
	var out []string
	for _, c := range p.Packages {
		out = append(out, c.Scope+" "+c.Name+" "+c.Version)
	}
	return strings.Join(out, "; ")
}

const debianRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n"

func dpkgText(name, version, more string) string {
	return "Package: " + name + "\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + version + "\n" + more + "\n"
}

func jarOf(t testing.TB, group, name, version string, inner ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	if name != "" {
		f, _ := w.Create("META-INF/maven/" + group + "/" + name + "/pom.properties")
		fmt.Fprintf(f, "#Generated\r\ngroupId=%s\r\nartifactId=%s\r\nversion=%s\r\n", group, name, version)
	}
	for i, data := range inner {
		f, _ := w.Create(fmt.Sprintf("BOOT-INF/lib/%d.jar", i))
		_, _ = f.Write(data)
	}
	_ = w.Close()
	return b.Bytes()
}

func TestDebianImage(t *testing.T) {
	system := "Metadata-Version: 2.1\nName: requests\nVersion: 2.28.1\n"
	sum := fmt.Sprintf("%x", md5.Sum([]byte(system))) // #nosec G401 -- as dpkg does
	const dist = "usr/lib/python3/dist-packages/"
	first := tarOf(t, tarFile{name: "etc/os-release", link: "soft ../usr/lib/os-release"}, tarFile{name: "usr/lib/os-release", text: debianRelease},
		tarFile{name: "./var/lib/dpkg/status", text: dpkgText("bash", "5.2.15-2", "") + dpkgText("old", "1.0", "")},
		tarFile{name: "app/node_modules/gone/package.json", text: `{"name":"gone","version":"1.0.0"}`},
		tarFile{name: "app/node_modules/stays/package.json", text: `{"name":"stays","version":"1.0.0","license":"MIT"}`},
		tarFile{name: "srv/node_modules/a/package.json", text: `{"name":"a","version":"1.0.0"}`},
		tarFile{name: "opt/node_modules/b/package.json", text: `{"name":"b","version":"1.0.0"}`})
	second := tarOf(t, tarFile{name: "var/lib/dpkg/status", text: dpkgText("bash", "5.2.15-2+b8", "") + dpkgText("libssl3", "3.0.15-1~deb12u1", "Source: openssl\n")},
		tarFile{name: "app/node_modules/.wh.gone"},
		tarFile{name: "srv/node_modules/c/package.json", text: `{"name":"c","version":"3.0.0"}`}, tarFile{name: "srv/.wh..wh..opq"}, // the order in a layer does not matter
		tarFile{name: "opt/node_modules", text: "now a file"},
		tarFile{name: "var/lib/dpkg/info/python3-requests.md5sums", text: sum + "  " + dist + "requests-2.28.1.dist-info/METADATA\n" + sum + "  " + dist + "idna-3.3.dist-info/METADATA\n"},
		tarFile{name: dist + "requests-2.28.1.dist-info/METADATA", text: system},
		tarFile{name: dist + "idna-3.3.dist-info/METADATA", text: "Name: idna\nVersion: 3.4\n\nVersion: 9\n"}, // changed after dpkg
		tarFile{name: "usr/local/lib/python3.12/site-packages/Foo_Bar-1.0.dist-info/METADATA", text: "Name: Foo_Bar\nVersion: 1.0\nLicense-Expression: BSD-3-Clause\n"},
		tarFile{name: "usr/local/bundle/specifications/rack-2.2.6.gemspec", text: "Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"2.2.6\"\n  s.licenses = [\"MIT\".freeze]\nend\n"},
		tarFile{name: "app/vendor/composer/installed.json", text: `{"packages":[{"name":"x/y","version":"v1.2.0","license":["MIT"]}],"dev":false}`},
		tarFile{name: "app/app.jar", text: string(jarOf(t, "org.app", "app", "1.0", jarOf(t, "org.lib", "lib", "2.0")))},
		tarFile{name: "app/strange.jar", text: string(jarOf(t, "", "", ""))},
		tarFile{name: "app/bad.jar", text: "no archive"},
		tarFile{name: "usr/bin/tool", text: "\x7fELF" + strings.Repeat("x", 5000)},
		tarFile{name: "app/node_modules/stays/test/fixtures/package.json", text: `{"name":"fixture","version":"1.0.0"}`},
		tarFile{name: "app/node_modules/twin/package.json", link: "hard app/node_modules/stays/package.json"})
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(second)
	_ = z.Close()
	p, err := ScanImage(savedImage(t, first, packed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	want := "debian:12 bash 5.2.15-2+b8; debian:12 libssl3 3.0.15-1~deb12u1; maven org.app:app 1.0; maven org.lib:lib 2.0; npm c 3.0.0; npm stays 1.0.0; packagist x/y v1.2.0; pypi foo-bar 1.0; pypi idna 3.4; rubygems rack 2.2.6"
	if got := packageText(p); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if p.Platform != "debian:12" || p.Artifact != "sha256:"+strings.Repeat("ab", 32) || p.FromSystem != 1 {
		t.Errorf("%q %q %d", p.Platform, p.Artifact, p.FromSystem)
	}
	if text := fmt.Sprint(p.Unchecked); len(p.Unchecked) != 2 || !strings.Contains(text, "app/bad.jar") || !strings.Contains(text, "app/strange.jar") {
		t.Error(p.Unchecked)
	}
	for _, c := range p.Packages {
		if c.Name == "libssl3" && c.Source != "openssl" {
			t.Errorf("%+v", c)
		}
	}
}

func TestOtherImages(t *testing.T) {
	info := "Name: six\nVersion: 1.16.0\n"
	sum := sha1.Sum([]byte(info)) // #nosec G401 -- as apk does
	alpine := "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\n\nP:py3-six\nV:1.16.0-r9\nA:x86_64\no:py3-six\nF:usr/lib/python3.12/site-packages/six-1.16.0.dist-info\nR:METADATA\na:0:0:644\nZ:Q1" +
		base64.StdEncoding.EncodeToString(sum[:]) + "\n\n"
	for _, c := range []struct {
		what, packages, unchecked string
		files                     []tarFile
	}{
		{"Alpine", "alpine:3.20 musl 1.2.5-r0; alpine:3.20 py3-six 1.16.0-r9", "", []tarFile{{name: "etc/os-release", text: "ID=alpine\nVERSION_ID=3.20.3\n"}, {name: "lib/apk/db/installed", text: alpine},
			{name: "usr/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA", text: info}}},
		{"Ubuntu", "ubuntu:24.04 bash 5.2.21-2ubuntu4", "", []tarFile{{name: "etc/os-release", text: "ID=ubuntu\nVERSION_ID=\"24.04\"\n"}, {name: "var/lib/dpkg/status", text: dpkgText("bash", "5.2.21-2ubuntu4", "")}}},
		{"small Debian", "debian:12 libc6 2.36-9", "", []tarFile{{name: "etc/os-release", text: debianRelease}, {name: "var/lib/dpkg/status", text: ""}, {name: "var/lib/dpkg/status.d/libc6", text: "Package: libc6\nVersion: 2.36-9\nArchitecture: amd64\n"}, {name: "var/lib/dpkg/status.d/libc6.md5sums", text: "x  y\n"}}},
		{"RPM", "npm a 1.0.0", "RPM", []tarFile{{name: "etc/os-release", text: "ID=\"rhel\"\nVERSION_ID=\"9.4\"\n"}, {name: "var/lib/rpm/rpmdb.sqlite", text: "SQLite format 3"}, {name: "node_modules/a/package.json", text: `{"name":"a","version":"1.0.0"}`}}},
		{"unknown system", "", "wolfi", []tarFile{{name: "etc/os-release", text: "ID=wolfi\nVERSION_ID=\"20230201\"\n"}, {name: "usr/lib/apk/db/installed", text: alpine}}},
		{"nothing", "", "no system packages", []tarFile{{name: "app", text: "x"}}},
	} {
		p, err := ScanImage(savedImage(t, tarOf(t, c.files...)))
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		if got := packageText(p); got != c.packages || (len(p.Unchecked) > 0) != (c.unchecked != "") || !strings.Contains(fmt.Sprint(p.Unchecked), c.unchecked) {
			t.Errorf("%s: %q %v", c.what, got, p.Unchecked)
		}
	}
}

func TestOCIArchive(t *testing.T) {
	blob := func(n int) string { return fmt.Sprintf("%064d", n) }
	layer := tarOf(t, tarFile{name: "etc/os-release", text: debianRelease}, tarFile{name: "var/lib/dpkg/status", text: dpkgText("bash", "5.2", "")})
	files := []tarFile{{name: "oci-layout", text: "{}"}, {name: "index.json", text: `{"manifests":[{"digest":"sha256:` + blob(1) + `"}]}`},
		{name: "blobs/sha256/" + blob(1), text: `{"manifests":[{"digest":"sha256:` + blob(2) + `","platform":{"os":"linux","architecture":"amd64"}},{"digest":"sha256:` + blob(9) + `","platform":{"os":"unknown","architecture":"unknown"}}]}`},
		{name: "blobs/sha256/" + blob(2), text: `{"layers":[{"digest":"sha256:` + blob(3) + `"}]}`}, {name: "blobs/sha256/" + blob(3), text: string(layer)}}
	p, err := ScanImage(tarFileAt(t, tarOf(t, files...)))
	if err != nil || packageText(p) != "debian:12 bash 5.2" || p.Artifact != "sha256:"+blob(2) {
		t.Fatalf("%+v %v", p, err)
	}
	// A missing or differently packed layer is said, not passed over.
	packer, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	files[4].text = string(packer.EncodeAll(layer, nil))
	if p, err = ScanImage(tarFileAt(t, tarOf(t, files...))); err != nil || packageText(p) != "debian:12 bash 5.2" || strings.Contains(fmt.Sprint(p.Unchecked), "layer") {
		t.Errorf("packed with zstd: %+v %v", p, err)
	}
	for _, damaged := range []string{"\x28\xb5\x2f\xfd....", files[4].text[:len(files[4].text)/2], "\x28\xb5\x2f\xfd\x00\xff" + files[4].text[6:]} {
		files[4].text = damaged
		if p, err = ScanImage(tarFileAt(t, tarOf(t, files...))); err != nil || !strings.Contains(fmt.Sprint(p.Unchecked), "damaged") {
			t.Error(p, err)
		}
	}
	if p, err = ScanImage(tarFileAt(t, tarOf(t, files[:4]...))); err != nil || !strings.Contains(fmt.Sprint(p.Unchecked), "not in the file") {
		t.Error(p, err)
	}
}

func TestImagesThatAreWrong(t *testing.T) {
	two := `[{"Config":"a","Layers":["x"]},{"Config":"b","Layers":["x"]}]`
	for what, data := range map[string][]byte{"no archive": []byte("hello"), "empty": nil, "packed": gzipOf("x"), "no image": tarOf(t, tarFile{name: "a", text: "b"}), "two images": tarOf(t, tarFile{name: "manifest.json", text: two}), "no layers": tarOf(t, tarFile{name: "manifest.json", text: "[]"})} {
		if _, err := ScanImage(tarFileAt(t, data)); err == nil {
			t.Errorf("%s was read", what)
		}
	}
	if _, err := ScanImage(t.TempDir()); err == nil {
		t.Error("a folder was read")
	}
	whole := tarOf(t, tarFile{name: "etc/os-release", text: debianRelease}, tarFile{name: "var/lib/dpkg/status", text: dpkgText("bash", "5.2", "")}, tarFile{name: "z", text: strings.Repeat("z", 5000)})
	p, err := ScanImage(savedImage(t, whole[:len(whole)-4000]))
	if err != nil || !strings.Contains(fmt.Sprint(p.Unchecked), "damaged") || packageText(p) == "" {
		t.Error("a cut layer is not reported", p, err)
	}
	// Names cannot lead out of the image, and nothing is written at all.
	p, err = ScanImage(savedImage(t, tarOf(t, tarFile{name: "../../etc/os-release", text: debianRelease}, tarFile{name: "/var/lib/dpkg/status", text: dpkgText("bash", "5.2", "")})))
	if err != nil || packageText(p) != "debian:12 bash 5.2" {
		t.Error(p, err)
	}
}

func TestImageLimits(t *testing.T) {
	old := maxImageUnpacked
	defer func() { maxImageUnpacked = old }()
	maxImageUnpacked = 1 << 20
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(tarOf(t, tarFile{name: "zeros", text: strings.Repeat("\x00", 8<<20)}))
	_ = z.Close()
	p, err := ScanImage(savedImage(t, packed.Bytes()))
	if err != nil || !strings.Contains(fmt.Sprint(p.Unchecked), "more than is allowed") {
		t.Error(p, err)
	}
}

// An image with very many files that the next layer takes away one by one must
// not take the square of their number.
func TestManyRemovedFiles(t *testing.T) {
	const n = 30_000
	below := make([]tarFile, n)
	above := make([]tarFile, n)
	for i := range n {
		below[i] = tarFile{name: fmt.Sprintf("a/%d/node_modules/x/package.json", i), text: `{"name":"x","version":"1.0.0"}`}
		above[i] = tarFile{name: fmt.Sprintf("a/.wh.%d", i)}
	}
	below = append(below, tarFile{name: strings.Repeat("d/", 50_000) + "node_modules/y/package.json", text: "{}"})
	one, two := tarOf(t, below...), tarOf(t, above...)
	im := &image{project: &Project{}, files: map[string]*imageFile{}, dirs: map[string]int{}}
	start := time.Now()
	if err := im.layer(bytes.NewReader(one)); err != nil {
		t.Fatal(err)
	}
	if err := im.layer(bytes.NewReader(two)); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 30*time.Second || len(im.files) != 0 {
		t.Errorf("%v, %d files left", took, len(im.files))
	}
	if im.longNames != 1 {
		t.Error("a name that is too long is not counted")
	}
}

func TestRemovalStaysInItsFolder(t *testing.T) {
	base := tarOf(t, tarFile{name: "etc/os-release", text: debianRelease}, tarFile{name: "var/lib/dpkg/status", text: dpkgText("bash", "5.2", "")})
	for _, name := range []string{"var/lib/dpkg/x/.wh...", "var/lib/dpkg/.wh..", "var/lib/dpkg/.wh.", ".wh..."} {
		p, err := ScanImage(savedImage(t, base, tarOf(t, tarFile{name: name})))
		if err != nil || packageText(p) != "debian:12 bash 5.2" {
			t.Errorf("%q hides packages: %q %v", name, packageText(p), err)
		}
	}
}

func TestGoProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	v := &inventory{anyRegistry: true}
	if !v.goProgram(raw) {
		t.Fatal("this program is not recognised")
	}
	if len(v.components) != 1 || v.components[0].Name != "stdlib" {
		t.Error(v.components)
	}
	v = &inventory{}
	v.goModules(&buildinfo.BuildInfo{GoVersion: "go1.24.1 X:nocoverageredesign", Main: debug.Module{Path: "x.test/app", Version: "v1.2.0+dirty"}, Deps: []*debug.Module{
		{Path: "x.test/a", Version: "v1.0.0"}, {Path: "x.test/b", Version: "v1.0.0", Replace: &debug.Module{Path: "y.test/b", Version: "v1.1.0"}}, {Path: "x.test/c", Version: "v1.0.0", Replace: &debug.Module{Path: "./c"}}}})
	if got := fmt.Sprint(v.components); !strings.Contains(got, "stdlib 1.24.1") || !strings.Contains(got, "x.test/app v1.2.0 ") || !strings.Contains(got, "y.test/b v1.1.0") || strings.Contains(got, "x.test/b") || v.unsupported != 1 {
		t.Error(got)
	}
	if v.goProgram([]byte("\x7fELF nothing")) || v.goProgram(raw[:4096]) {
		t.Error("a broken program is read")
	}
}

func FuzzImage(f *testing.F) {
	f.Add(tarOf(f, tarFile{name: "etc/os-release", text: debianRelease}, tarFile{name: "a.jar", text: string(jarOf(f, "a", "b", "1"))}))
	f.Fuzz(func(t *testing.T, layer []byte) {
		im := &image{project: &Project{}, files: map[string]*imageFile{}, dirs: map[string]int{}}
		_ = im.layer(bytes.NewReader(layer))
		_ = im.layer(bytes.NewReader(layer))
		im.collect()
		for dir, n := range im.dirs {
			if n < 0 {
				t.Error(dir, n)
			}
		}
	})
}

// Each Java archive has its own limit, but many of them together have one too.
func TestNestedJavaArchivesShareOneLimit(t *testing.T) {
	old := maxImageJars
	defer func() { maxImageJars = old }()
	maxImageJars = 8 << 20
	middle := jarOf(t, "org.example", "inner", "1.0", make([]byte, 3<<20))
	nest := func(n int) []byte {
		list := make([][]byte, n)
		for i := range list {
			list[i] = middle
		}
		return jarOf(t, "org.example", "outer", "1.0", list...)
	}
	scan := func(files ...tarFile) *Project {
		p, err := ScanImage(savedImage(t, tarOf(t, files...)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := scan(tarFile{name: "app/a.jar", text: string(nest(1))}); strings.Contains(fmt.Sprint(p.Unchecked), "not checked completely") {
		t.Errorf("a small archive: %v", p.Unchecked)
	}
	p := scan(tarFile{name: "app/a.jar", text: string(nest(8))}, tarFile{name: "app/b.jar", text: string(nest(8))})
	if strings.Count(fmt.Sprint(p.Unchecked), "not checked completely") != 2 {
		t.Errorf("large archives: %v", p.Unchecked)
	}
}
