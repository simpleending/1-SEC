package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scanFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// scanData fills a data folder from files, the way a computer without a
// connection does.
func scanData(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	archive, kev := filepath.Join(dir, "all.zip"), filepath.Join(dir, "kev.json")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	for id, name := range map[string]string{"GHSA-aaaa-aaaa-aaaa": "one", "MAL-2026-1": "evil"} {
		w, _ := z.Create(id + ".json")
		fmt.Fprintf(w, `{"id":%q,"modified":"2026-12-01T00:00:00Z","summary":"about \u001b[2J %s","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`, id, name, name)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(kev, []byte(`{"dateReleased":"`+now+`","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0002"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	data := filepath.Join(dir, "data")
	if err := updateExposureData([]string{"--data-dir", data, "--import", "npm=" + archive, "--import", "kev=" + kev}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	return data
}

func lockOf(packages ...string) string {
	var list []string
	for _, p := range packages {
		name, version, _ := strings.Cut(p, "@")
		list = append(list, fmt.Sprintf(`"node_modules/%s":{"version":%q}`, name, version))
	}
	return `{"lockfileVersion":3,"packages":{` + strings.Join(list, ",") + `}}`
}

func TestScanProjectExitCodes(t *testing.T) {
	data := scanData(t)
	clean := scanFiles(t, map[string]string{"package-lock.json": lockOf("one@2.0.0")})
	weak := scanFiles(t, map[string]string{"package-lock.json": lockOf("one@1.0.0")})
	dev := scanFiles(t, map[string]string{"package-lock.json": strings.Replace(lockOf("one@1.0.0"), `"1.0.0"`, `"1.0.0","dev":true`, 1)})
	hostile := scanFiles(t, map[string]string{"package-lock.json": strings.Replace(lockOf("evil@1.0.0"), `"1.0.0"`, `"1.0.0","dev":true`, 1)})
	unread := scanFiles(t, map[string]string{"package-lock.json": lockOf("one@2.0.0"), "mix.lock": "x"})
	build := scanFiles(t, map[string]string{"package-lock.json": lockOf("one@2.0.0"), ".github/workflows/a.yml": "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n"})
	known := scanFiles(t, map[string]string{"requirements.txt": "agent-framework==1.26.1\n"})
	for _, c := range []struct {
		what string
		args []string
		want int
	}{
		{"clean", []string{clean}, scanClean},
		{"a weakness", []string{weak}, scanFound},
		{"a weakness below the level", []string{weak, "--fail-on", "critical"}, scanClean},
		{"never", []string{weak, "--fail-on=never"}, scanClean},
		{"development only", []string{dev}, scanFound},
		{"development left out", []string{dev, "--ignore-dev"}, scanClean},
		{"hostile development package", []string{"--ignore-dev", "--fail-on", "critical", hostile}, scanFound},
		{"not all was read", []string{unread}, scanUnchecked},
		{"not all was read, allowed", []string{unread, "--allow-unchecked"}, scanClean},
		{"a build that strangers can change", []string{build}, scanFound},
		{"no data", []string{clean, "--data-dir", t.TempDir()}, scanUnchecked},
		{"a known hostile release without data", []string{known, "--data-dir", t.TempDir()}, scanFound},
	} {
		for _, format := range []string{"table", "json", "sarif"} {
			args := append([]string{"--data-dir", data, "--format", format}, c.args...)
			var out, notes bytes.Buffer
			code, err := scanProject(args, &out, &notes)
			if err != nil || code != c.want {
				t.Errorf("%s as %s: exit %d, %v; want %d\n%s", c.what, format, code, err, c.want, out.String())
			}
			if format != "table" && !json.Valid(out.Bytes()) {
				t.Errorf("%s: no valid JSON", c.what)
			}
			if strings.Contains(out.String(), "\x1b[2J") {
				t.Errorf("%s as %s: text from outside controls the terminal", c.what, format)
			}
		}
	}
	for _, args := range [][]string{{}, {clean, weak}, {clean, "--fail-on", "hihg"}, {clean, "--format", "xml"}, {clean, "--max-data-days", "0"}, {clean, "--trusted-action-owners", "a/b"}, {clean, "--unknown"}, {filepath.Join(clean, "missing")}} {
		if code, err := scanProject(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || code != 1 {
			t.Errorf("%q was accepted with %d", args, code)
		}
	}
}

func TestScanSARIFNamesTheFile(t *testing.T) {
	dir := scanFiles(t, map[string]string{"a b/package-lock.json": lockOf("one@1.0.0", "evil@1.0.0"), "mix.lock": ""})
	target := filepath.Join(t.TempDir(), "out.sarif")
	if code, err := scanProject([]string{dir, "--data-dir", scanData(t), "--format", "sarif", "--output", target}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil || code != scanFound {
		t.Fatal(code, err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					Place struct {
						File struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
			Invocations []struct {
				Notices []any `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if json.Unmarshal(data, &doc) != nil || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 || len(doc.Runs[0].Invocations[0].Notices) != 1 {
		t.Fatal(string(data))
	}
	run := doc.Runs[0]
	for _, r := range run.Results {
		if r.Level != "error" || run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID || r.Locations[0].Place.File.URI != "a%20b/package-lock.json" {
			t.Errorf("%+v", r)
		}
	}
	if run.Results[0].RuleID != "MAL-2026-1" {
		t.Error("the hostile package is not first")
	}
}

func TestScanWritesSBOMAndChecksLicenses(t *testing.T) {
	dir := scanFiles(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/one":{"version":"2.0.0","license":"AGPL-3.0"}}}`})
	data, target := scanData(t), filepath.Join(t.TempDir(), "bom.json")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"--allow-licenses", "MIT,Apache-2.0"}, scanFound},
		{[]string{"--allow-licenses", "MIT", "--fail-on", "never"}, scanClean},
		{[]string{"--allow-licenses", "AGPL-3.0-only"}, scanClean},
		{[]string{"--sbom", "cyclonedx", "--sbom-file", target}, scanClean},
	} {
		var out bytes.Buffer
		if code, err := scanProject(append([]string{dir, "--data-dir", data}, c.args...), &out, &bytes.Buffer{}); err != nil || code != c.want {
			t.Errorf("%q: %d %v\n%s", c.args, code, err, out.String())
		}
	}
	// The list can be scanned in place of the folder.
	if code, err := scanProject([]string{target, "--data-dir", data}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil || code != scanClean {
		t.Error(code, err)
	}
	for _, args := range [][]string{{"--sbom", "cyclonedx"}, {"--sbom-file", target}, {"--sbom", "xml", "--sbom-file", target}} {
		if _, err := scanProject(append([]string{dir}, args...), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestScanImageCommand(t *testing.T) {
	var layer, image bytes.Buffer
	add := func(w *tar.Writer, name, text string) {
		t.Helper()
		if err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(text)), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(text))
	}
	w := tar.NewWriter(&layer)
	add(w, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.1\n")
	add(w, "lib/apk/db/installed", "P:musl\nV:1.2.5-r0\nA:x86_64\n\n")
	add(w, "app/node_modules/evil/package.json", `{"name":"evil","version":"1.0.0"}`)
	_ = w.Close()
	w = tar.NewWriter(&image)
	add(w, "l/layer.tar", layer.String())
	add(w, "manifest.json", `[{"Config":"c.json","Layers":["l/layer.tar"]}]`)
	_ = w.Close()
	target := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(target, image.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := scanImage([]string{target, "--data-dir", scanData(t)}, &out, &bytes.Buffer{})
	if err != nil || code != scanFound || !strings.Contains(out.String(), "MALICIOUS") || !strings.Contains(out.String(), "there is no Alpine data") {
		t.Errorf("%d %v %s", code, err, out.String())
	}
	if _, err := scanImage([]string{t.TempDir()}, &out, &bytes.Buffer{}); err == nil {
		t.Error("a folder was taken for an image")
	}
}

func TestScanProjectSaysWhereAPackageIsUsed(t *testing.T) {
	data := scanData(t)
	dir := scanFiles(t, map[string]string{"package-lock.json": lockOf("one@1.0.0"), "a.js": "const one = require('one')\n"})
	run := func(args ...string) string {
		t.Helper()
		var out, notes bytes.Buffer
		if code, err := scanProject(append([]string{dir, "--data-dir", data}, args...), &out, &notes); err != nil || code != scanFound {
			t.Fatalf("exit %d, %v", code, err)
		}
		return out.String()
	}
	if got := run("--usage"); !strings.Contains(got, "YOUR SOURCE") || !strings.Contains(got, "imported in a.js:1") {
		t.Error(got)
	}
	if got := run("--usage", "--json"); !strings.Contains(got, `"state": "imported"`) {
		t.Error(got)
	}
	if got := run(); strings.Contains(got, "YOUR SOURCE") || strings.Contains(got, "a.js") {
		t.Error(got)
	}
	var out, notes bytes.Buffer
	if _, err := scanProject([]string{filepath.Join(dir, "package-lock.json"), "--data-dir", data, "--usage"}, &out, &notes); err == nil {
		t.Error("--usage with one file gave no error")
	}
}
