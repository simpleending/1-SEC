package exposure

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var scanDay = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func osvText(id, ecosystem, name, events, more string) string {
	return fmt.Sprintf(`{"id":%q,"modified":"2026-12-01T00:00:00Z","summary":"about %s","affected":[{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[%s]}]}]%s}`, id, name, ecosystem, name, events, more)
}

func zipOf(t testing.TB, records ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i, r := range records {
		f, err := w.Create(fmt.Sprintf("%d.json", i))
		if err == nil {
			_, err = f.Write([]byte(r))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(text string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	return b.Bytes()
}

// dataServer stands in for the public addresses.
func dataServer(t *testing.T, files map[string][]byte) *PublicData {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Last-Modified", scanDay.Add(-2*time.Hour).Format(http.TimeFormat))
		_, _ = w.Write(data)
	}))
	t.Cleanup(server.Close)
	d := OpenPublicData(filepath.Join(t.TempDir(), "data"), nil)
	d.osv, d.kev, d.epss, d.now = server.URL+"/", server.URL+"/kev", server.URL+"/epss", func() time.Time { return scanDay }
	return d
}

const kevText = `{"dateReleased":"2026-12-31T10:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0002"}]}`

var epssText = "#model_version:v2025.03.14,score_date:2026-12-31T00:00:00+0000\ncve,epss,percentile\nCVE-2026-0001,0.90000,0.99000\nCVE-2026-0003,0.00100,0.10000\n"

func npmRecords(t testing.TB) []byte {
	return zipOf(t,
		osvText("GHSA-aaaa-aaaa-aaaa", "npm", "one", `{"introduced":"0"},{"fixed":"1.5.0"}`, `,"aliases":["CVE-2026-0001"],"database_specific":{"severity":"MODERATE"}`),
		osvText("GHSA-bbbb-bbbb-bbbb", "npm", "two", `{"introduced":"0"},{"fixed":"3.0.0"}`, `,"aliases":["CVE-2026-0002"],"database_specific":{"severity":"LOW"}`),
		osvText("GHSA-cccc-cccc-cccc", "npm", "one", `{"introduced":"0"},{"last_affected":"1.0.0"}`, `,"aliases":["CVE-2026-0003"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`),
		osvText("GHSA-dddd-dddd-dddd", "npm", "two", `{"introduced":"3.0.0"}`, ""),
		osvText("GHSA-eeee-eeee-eeee", "npm", "two", `{"introduced":"0"}`, `,"withdrawn":"2026-12-02T00:00:00Z"`),
		osvText("MAL-2026-1", "npm", "evil", `{"introduced":"0"}`, ""),
		osvText("GHSA-ffff-ffff-ffff", "npm", "odd", `{"introduced":"0"},{"fixed":"2.0.0"}`, ""),
		osvText("GHSA-gggg-gggg-gggg", "npm", "nobody-uses-this", `{"introduced":"0"}`, ""))
}

const npmLock = `{"lockfileVersion":3,"packages":{"node_modules/one":{"version":"1.0.0"},"node_modules/two":{"version":"2.0.0","dev":true},
	"node_modules/evil":{"version":"9.9.9"},"node_modules/odd":{"version":"1.x"},"node_modules/fine":{"version":"1.0.0"}}}`

func TestProjectAgainstData(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, map[string]string{"web/package-lock.json": npmLock, "node_modules/hidden/package-lock.json": npmLock})
	d := dataServer(t, map[string][]byte{"/npm/all.zip": npmRecords(t), "/kev": []byte(kevText), "/epss": gzipOf(epssText)})
	p, err := ScanProject(dir, nil)
	if err != nil || len(p.Packages) != 5 || p.Skipped != 1 || len(p.Unchecked) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if got := p.Ecosystems(); len(got) != 1 || got[0] != "npm" {
		t.Fatal(got)
	}
	// Without data nothing is called clean.
	r, err := p.Match(d, 24*time.Hour)
	if err != nil || len(r.Findings) != 0 || len(p.Unchecked) != 2 {
		t.Fatalf("%+v %v", r.Findings, p.Unchecked)
	}
	if err := d.Update(context.Background(), []string{"npm", "KEV", "EPSS"}); err != nil {
		t.Fatal(err)
	}
	p, _ = ScanProject(dir, nil)
	if r, err = p.Match(d, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.Findings {
		chance := -1.0
		if f.EPSS != nil {
			chance = f.EPSS.Chance
		}
		got = append(got, fmt.Sprint(f.Kind, " ", f.ID, " ", f.Name, " ", f.Severity, " ", f.FixedVersion, " ", f.KnownExploited, " ", f.Dev, " ", chance))
	}
	want := []string{ // hostile, attacked now, likely to be attacked, then the rest
		"malicious MAL-2026-1 evil critical  false false -1",
		"vulnerable CVE-2026-0002 two low 3.0.0 true true -1",
		"vulnerable CVE-2026-0001 one medium 1.5.0 false false 0.9",
		"vulnerable CVE-2026-0003 one critical  false false 0.001",
		"undecided GHSA-ffff-ffff-ffff odd unknown  false false -1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(p.Unchecked) != 1 || !strings.Contains(p.Unchecked[0].Reason, "cannot be compared") {
		t.Error(p.Unchecked)
	}
	for _, c := range []struct {
		level string
		want  int
	}{{"critical", 2}, {"high", 2}, {"medium", 3}, {"low", 4}} {
		n := 0
		for _, f := range r.Findings {
			if f.Fails(c.level) {
				n++
			}
		}
		if n != c.want {
			t.Errorf("%d findings fail at %s, want %d", n, c.level, c.want)
		}
	}
	if !(ProjectFinding{Kind: FindingVulnerable, Severity: "unknown"}).Fails("high") {
		t.Error("a weakness without a severity passes in silence")
	}
	// Old data still gives findings, and says that it is old.
	d.now = func() time.Time { return scanDay.Add(30 * 24 * time.Hour) }
	p, _ = ScanProject(dir, nil)
	if r, _ = p.Match(d, 7*24*time.Hour); len(r.Findings) != 5 || !strings.Contains(fmt.Sprint(p.Unchecked), "30 days old; fetch it again") {
		t.Errorf("%d findings, %v", len(r.Findings), p.Unchecked)
	}
}

func TestDataThatIsNotUsed(t *testing.T) {
	good := npmRecords(t)
	files := map[string][]byte{"/npm/all.zip": good, "/kev": []byte(kevText), "/epss": gzipOf(epssText)}
	d := dataServer(t, files)
	all := []string{"npm", "KEV", "EPSS"}
	if err := d.Update(context.Background(), all); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, name := range all {
		before[name], _ = os.ReadFile(d.path(name))
	}
	fine := osvText("GHSA-aaaa-aaaa-aaaa", "npm", "one", `{"introduced":"0"}`, "")
	for _, c := range []struct{ what, name, path, body string }{
		{"cut off", "npm", "/npm/all.zip", string(good[:len(good)/2])},
		{"no archive", "npm", "/npm/all.zip", "<html>Sign in to the guest network</html>"},
		{"empty archive", "npm", "/npm/all.zip", string(zipOf(t))},
		{"many broken records", "npm", "/npm/all.zip", string(zipOf(t, fine, fine, fine, fine, "{}", "nothing"))},
		{"far fewer records", "npm", "/npm/all.zip", string(zipOf(t, fine))},
		{"another ecosystem", "npm", "/npm/all.zip", string(zipOf(t, strings.ReplaceAll(fine, `"npm"`, `"PyPI"`)))},
		{"wrong count", "KEV", "/kev", strings.Replace(kevText, `"count":1`, `"count":2`, 1)},
		{"from the future", "KEV", "/kev", strings.Replace(kevText, "2026-12-31", "2028-12-31", 1)},
		{"not packed", "EPSS", "/epss", epssText},
		{"other columns", "EPSS", "/epss", string(gzipOf(strings.Replace(epssText, "percentile", "rank", 1)))},
		{"chance above one", "EPSS", "/epss", string(gzipOf(strings.NewReplacer("0.90000", "9", "0.00100", "NaN").Replace(epssText)))},
		{"cut off", "EPSS", "/epss", string(gzipOf(epssText)[:60])},
	} {
		old := files[c.path]
		files[c.path] = []byte(c.body)
		if err := d.Update(context.Background(), []string{c.name}); err == nil {
			t.Errorf("%s %s was used", c.name, c.what)
		}
		files[c.path] = old
		if now, _ := os.ReadFile(d.path(c.name)); !bytes.Equal(now, before[c.name]) {
			t.Errorf("%s %s: the older file is gone", c.name, c.what)
		}
	}
	delete(files, "/npm/all.zip")
	if err := d.Update(context.Background(), []string{"npm"}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Error(err)
	}
	if err := d.Update(context.Background(), []string{"../x"}); err == nil {
		t.Error("an unknown name was fetched")
	}
	if left, _ := filepath.Glob(filepath.Join(d.dir, "*.tmp")); len(left) > 0 {
		t.Error("left over:", left)
	}
	// A file that changed on the disk is noticed.
	for _, at := range []int{len(before["npm"]) - 5, len(before["npm"]) / 2} {
		bad := bytes.Clone(before["npm"])
		bad[at] ^= 0x55
		_ = os.WriteFile(d.path("npm"), bad, 0o600)
		if _, _, err := d.advisories("npm", map[string]bool{"npm\x00one": true}, 100); err == nil {
			t.Error("a damaged file was read, byte", at)
		}
	}
}

func TestDataStaysWithItsServer(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(npmRecords(t)) }))
	defer other.Close()
	first := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer first.Close()
	d := OpenPublicData(t.TempDir(), nil)
	d.osv = first.URL + "/"
	if err := d.Update(context.Background(), []string{"npm"}); err == nil || !strings.Contains(err.Error(), "somewhere else") {
		t.Error(err)
	}
}

func TestProjectFolderIsUntrusted(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	put(t, outside, map[string]string{"package-lock.json": npmLock, "Cargo.lock": "x"})
	files := map[string]string{
		"package.json": `{"dependencies":{"a":"1"}}`, "ok/package.json": `{"dependencies":{"a":"1"}}`, "ok/package-lock.json": npmLock, "ok/sub/package.json": `{"devDependencies":{}}`,
		"nothing/package.json": `{"name":"x"}`, "bad/Cargo.lock": "no lock file", "bun/bun.lockb": "\x00", "skip/me/package-lock.json": npmLock,
		".github/workflows/a.yml": "on: push\n", "tool/action.yaml": "runs: {}\n", "other.yml": "x: 1\n", "pom.xml": "<project></project>",
		strings.Repeat("d/", maxProjectDepth+2) + "package-lock.json": npmLock,
	}
	put(t, dir, files)
	big, err := os.Create(filepath.Join(dir, "ok", "yarn.lock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = big.Truncate(MaxDocument + 1)
	_ = big.Close()
	linked := os.Symlink(filepath.Join(outside, "package-lock.json"), filepath.Join(dir, "npm-shrinkwrap.json")) == nil
	linked = linked && os.Symlink(outside, filepath.Join(dir, "away")) == nil
	if !linked && runtime.GOOS != "windows" {
		t.Error("no links on this system")
	}
	p, err := ScanProject(dir, []string{"skip/me"})
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprint(p.Unchecked)
	for _, want := range []string{"{package.json no lock file", "{bad/Cargo.lock document is not", "{bun/bun.lockb the binary form", "{ok/yarn.lock it is larger than 32 MiB}", "too deep", "{pom.xml only packages that this file names"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in %s", want, text)
		}
	}
	if linked && (!strings.Contains(text, "{npm-shrinkwrap.json it is a link") || p.Links != 2) {
		t.Error(text, p.Links)
	}
	for _, never := range []string{"ok/package.json", "ok/sub", "nothing", "skip"} {
		if strings.Contains(text, never) {
			t.Errorf("%q should not be in %s", never, text)
		}
	}
	if len(p.Files) != 2 || p.Files[0].Path != "ok/package-lock.json" || p.Skipped != 1 || len(p.Workflows) != 2 {
		t.Errorf("%+v %d %v", p.Files, p.Skipped, p.Workflows)
	}
	if p, err = ScanProject(t.TempDir(), nil); err != nil || len(p.Unchecked) != 1 {
		t.Error("an empty folder looks checked", p, err)
	}
	if _, err = ScanProject(filepath.Join(dir, "other.yml"), nil); err == nil {
		t.Error("any file is taken for a lock file")
	}
	if _, err = ScanProject(filepath.Join(dir, "missing"), nil); err == nil {
		t.Error("a missing folder is clean")
	}
	sbom := filepath.Join(dir, "what.json")
	_ = os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1.0.0"}]}`), 0o600)
	if p, err = ScanProject(sbom, nil); err != nil || len(p.Packages) != 1 {
		t.Error("an SBOM is not read", p, err)
	}
	_ = os.WriteFile(sbom, []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"name":"a","versionInfo":"1.0.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/a@1.0.0"}]}]}`), 0o600)
	if p, err = ScanProject(sbom, nil); err != nil || len(p.Packages) != 1 {
		t.Error("an SPDX SBOM is not read", p, err)
	}
}

// Distributions name the release, and the folders of OSV do not.
func TestSystemPackagesAgainstData(t *testing.T) {
	d := dataServer(t, map[string][]byte{
		"/Debian/all.zip": zipOf(t, osvText("DEBIAN-CVE-2026-0005", "Debian:12", "openssl", `{"introduced":"0"},{"fixed":"3.0.11-1~deb12u3"}`, `,"upstream":["CVE-2026-0005"]`),
			osvText("DEBIAN-CVE-2026-0006", "Debian:11", "openssl", `{"introduced":"0"}`, "")),
		"/Ubuntu/all.zip": zipOf(t, osvText("UBUNTU-CVE-2026-0005", "Ubuntu:24.04:LTS", "openssl", `{"introduced":"0"},{"fixed":"3.0.13-0ubuntu3.5"}`, `,"severity":[{"type":"Ubuntu","score":"medium"}]`),
			osvText("UBUNTU-CVE-2026-0007", "Ubuntu:Pro:24.04:LTS", "openssl", `{"introduced":"0"}`, "")),
		"/kev": []byte(kevText)})
	if err := d.Update(context.Background(), []string{"Debian", "Ubuntu", "KEV"}); err != nil {
		t.Fatal(err)
	}
	p := &Project{}
	v := &inventory{}
	v.add(Component{Scope: "debian:12", Name: "libssl3", Version: "3.0.11-1~deb12u2", Source: "openssl"})
	v.add(Component{Scope: "ubuntu:24.04", Name: "libssl3t64", Version: "3.0.13-0ubuntu3.4", Source: "openssl"})
	v.add(Component{Scope: "debian:", Name: "x", Version: "1"})
	v.add(Component{Scope: "rhel:9", Name: "y", Version: "1-1"})
	p.add("image", "test", v)
	r, err := p.Match(d, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, f := range r.Findings {
		got += fmt.Sprintln(f.ID, f.Name, f.Source, f.FixedVersion, f.Severity)
	}
	if want := "CVE-2026-0005 libssl3 openssl 3.0.11-1~deb12u3 unknown\nUBUNTU-CVE-2026-0005 libssl3t64 openssl 3.0.13-0ubuntu3.5 medium\n"; got != want {
		t.Errorf("got %s want %s", got, want)
	}
	if len(p.Unchecked) != 2 {
		t.Error(p.Unchecked)
	}
}
