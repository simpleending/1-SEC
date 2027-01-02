package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/exposure"
)

// fakeProgram puts a shell script with this name first in PATH.
func fakeProgram(t *testing.T, name, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil { // #nosec G306 -- it has to run
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestScanInstallWithNPM(t *testing.T) {
	fakeProgram(t, "npm", `
if [ "$1" = prefix ]; then pwd -P; exit; fi
case " $* " in
*" --package-lock-only "*)
	[ -n "$npm_config_prefer_offline" ] && exit 9
	case " $* " in *" --ignore-scripts "*) ;; *) exit 8 ;; esac
	case " $* " in *" none "*) echo "npm error 404 none" >&2; exit 1 ;; *" nolock "*) exit 0 ;; esac
	version=2.0.0; name=one; from=
	case " $* " in *" evil "*) name=evil; version=1.0.0 ;; *" weak "*) version=1.0.0 ;; *" odd "*) version=1.x ;; *" git "*) from=',"resolved":"git+ssh://git@example.test/git.git#1"' ;; esac
	printf '{"lockfileVersion":3,"packages":{"":{},"node_modules/%s":{"version":"%s"%s}}}' "$name" "$version" "$from" > package-lock.json
	touch in-the-copy ;;
*) echo "$npm_config_prefer_offline $*" > "$LOG"; [ "$2" = fails ] && exit 7; exit 0 ;;
esac
`)
	data := scanData(t)
	project := scanFiles(t, map[string]string{"package.json": `{"name":"x","dependencies":{"lodahs":"1"}}`, ".npmrc": "a=b\n", "web/package.json": "{}", "node_modules/a/package.json": "{}"})
	t.Chdir(project)
	for _, c := range []struct {
		what string
		args []string
		code int
		ran  string
		text string
	}{
		{"a clean package", []string{"npm", "install", "one"}, 0, "true install one", "npm lodahs looks like lodash"},
		{"a hostile package", []string{"npm", "install", "evil"}, scanFound, "", "MALICIOUS"},
		{"a hostile package, whatever is allowed", []string{"--allow-unchecked", "--fail-on", "never", "npm", "i", "-D", "evil"}, scanFound, "", "Nothing was installed"},
		{"a weakness", []string{"npm", "add", "weak"}, 0, "true add weak", "GHSA-aaaa-aaaa-aaaa"},
		{"a weakness that stops", []string{"--fail-on", "high", "npm", "add", "weak"}, scanFound, "", "GHSA-aaaa-aaaa-aaaa"},
		{"no exact release", []string{"npm", "install", "git"}, scanUnchecked, "", "no exact release"},
		{"only a weakness in doubt", []string{"npm", "install", "odd"}, 0, "true install odd", "cannot be compared"},
		{"only a weakness in doubt, and weaknesses stop", []string{"--fail-on", "high", "npm", "install", "odd"}, scanUnchecked, "", "cannot be compared"},
		{"no data", []string{"--data-dir", t.TempDir(), "npm", "install", "one"}, scanUnchecked, "", "--allow-unchecked installs anyway"},
		{"no data, allowed", []string{"--data-dir", t.TempDir(), "--allow-unchecked", "npm", "install", "one"}, 0, "true install one", ""},
		{"only the check", []string{"--check-only", "npm", "install", "one"}, 0, "", ""},
		{"everywhere", []string{"npm", "install", "-g", "one", "--", "x"}, 0, "true install -g one -- x", ""},
		{"npm itself fails", []string{"npm", "install", "fails"}, 7, "true install fails", ""},
		{"npm finds nothing", []string{"npm", "install", "none"}, 1, "", "npm error 404 none"},
		{"no lock file", []string{"npm", "install", "nolock"}, 1, "", "no lock file"},
		{"ci without a lock file", []string{"npm", "ci"}, 1, "", "no lock file"},
		{"another folder", []string{"npm", "install", "--prefix=/x", "one"}, 1, "", "--prefix is not understood"},
		{"another command", []string{"npm", "run", "one"}, 1, "", "npm install"},
		{"another program", []string{"sh", "-c", "true"}, 1, "", "only npm and pip"},
		{"nothing", nil, 1, "", "write the command"},
	} {
		log := filepath.Join(t.TempDir(), "log")
		t.Setenv("LOG", log)
		var out, notes bytes.Buffer
		code, err := scanInstall(append([]string{"--data-dir", data}, c.args...), &out, &notes)
		if err != nil {
			notes.WriteString(err.Error())
		}
		ran, _ := os.ReadFile(log)
		if code != c.code || strings.TrimSpace(string(ran)) != c.ran || !strings.Contains(notes.String(), c.text) {
			t.Errorf("%s: exit %d, want %d; ran %q, want %q\n%s", c.what, code, c.code, ran, c.ran, notes.String())
		}
	}
	entries, _ := os.ReadDir(project)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{".npmrc", "node_modules", "package.json", "web"}; !slices.Equal(names, want) {
		t.Errorf("the project changed: %q", names)
	}
	if err := os.WriteFile("package-lock.json", []byte(lockOf("evil@1.0.0")), 0o600); err != nil {
		t.Fatal(err)
	}
	var notes bytes.Buffer
	if code, err := scanInstall([]string{"--data-dir", data, "npm", "ci"}, &notes, &notes); code != scanFound || err != nil {
		t.Errorf("npm ci with a hostile package in the lock file: %d %v\n%s", code, err, notes.String())
	}
}

func TestScanInstallWithPip(t *testing.T) {
	fakeProgram(t, "pip3", `
[ "$PIP_ONLY_BINARY" = ":all:" ] || exit 9
for last; do before=$now; now=$last; done
case " $* " in
*" --dry-run "*)
	version=2.0; case " $* " in *" evil "*) version=1.26.1 ;; esac
	printf '{"version":"1","install":[{"metadata":{"name":"Agent_Framework","version":"%s"},"requested":true,"download_info":{"url":"https://files.pythonhosted.org/a.whl"}},{"is_direct":true,"metadata":{"name":"own","version":"1"},"download_info":{"url":"file:///src","dir_info":{}}}]}' $version > "$last" ;;
*) [ "$before" = --constraint ] && cat "$last" > "$LOG" ;;
esac
`)
	data, log := t.TempDir(), filepath.Join(t.TempDir(), "log")
	t.Setenv("LOG", log)
	t.Chdir(scanFiles(t, map[string]string{"x.txt": "agent-framework\n", "bad.txt": "x @ https://example.test/x.tar.gz\n"}))
	run := func(args ...string) (int, string, string) {
		_ = os.Remove(log)
		var notes bytes.Buffer
		code, err := scanInstall(append([]string{"--data-dir", data}, args...), &notes, &notes)
		if err != nil {
			notes.WriteString(err.Error())
		}
		ran, _ := os.ReadFile(log)
		return code, string(ran), notes.String()
	}
	if code, ran, text := run("pip3", "install", "evil"); code != scanFound || ran != "" {
		t.Error(code, ran, text)
	}
	if code, ran, text := run("--allow-unchecked", "pip3", "install", "-r", "x.txt"); code != 0 || ran != "agent-framework==2.0\n" {
		t.Error(code, ran, text)
	}
	if code, ran, text := run("pip3", "install", "good"); code != scanUnchecked || ran != "" {
		t.Error("without data:", code, ran, text)
	}
	for _, word := range []string{"git+https://example.test/x", "x @ https://example.test/x.whl", "./x.tar.gz", "https://example.test/x.zip#sha256=1", "--no-binary=x", "--", "-rbad.txt"} {
		if code, ran, text := run("--allow-unchecked", "pip3", "install", word); code != 1 || ran != "" {
			t.Error(word, code, ran, text)
		}
	}
	if code, _, _ := run("pip3", "--proxy", "x", "install", "good"); code != 1 {
		t.Error("words before install were accepted")
	}
}

func TestRequirementsThatRunCode(t *testing.T) {
	t.Setenv("NEED_TEST_NAME", "git+https://example.test/x")
	check := func(text string) error {
		t.Helper()
		dir := scanFiles(t, map[string]string{"app/a.txt": text, "good.txt": "# nothing\nflask\n", "bad.txt": "flask\n\ngit+https://example.test/x\n", "app/b.txt": "-r a.txt\n", "app/bad.txt": "flask\n"})
		return checkNeeds([]string{filepath.Join(dir, "app", "a.txt")})
	}
	for _, text := range []string{
		"", "flask", "Flask==3.0 # words\n  # more\n", "\ufeffflask[async,x] >=2,<4 ; python_version < '4'\r\n", "a~=1.0\nb!=1\nc (>=1)\nd==1!2.0+cu118\ne==1.*\n",
		"a==1 \\\n    --hash=sha256:ab \\\n    --hash sha256:cd\n", "--pre\n--require-hashes\n--only-binary=:all:\n-i https://pypi.org/simple\n", "-r ../good.txt\n-cbad.txt\n", "--constraint=../good.txt\n",
		"-r b.txt\n", // the two name each other
		"# -*- coding: utf-8 -*-\nflask\n", "a # git+https://example.test/x\n", "a-zip\ntarfile.x\n",
	} {
		if err := check(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, text := range []string{
		"x @ https://example.test/x.tar.gz", "x@git+https://example.test/x", "git+https://example.test/x", "https://example.test/x", "https://example.test/x.whl", "file:x.zip",
		"./x", "./x.tar.gz", "x.tar.gz", "x.zip ; python_version > '3'", "x.tbz[a]", "x.whl", "..", "sub/x", "C:\\x",
		"-e .", "-e git+https://example.test/x", "--editable=x", "--edit x", "--no-binary x", "--no-binary=:all:", "--only-binary :none:", "a --no-binary=a", "a --hash=sha256:ab --no-binary a",
		"-r ../bad.txt", "-r../bad.txt", "--requirement=../bad.txt", "--pre -c ../bad.txt", "-r=x.txt", "-r gone.txt", "-r https://example.test/r.txt", "-r .", "-r \"../good.txt\"", "-r",
		"--extra-index-url https://example.test/simple", "-f ./wheels", "--global-option=x", "--unknown",
		"a \\\n@ https://example.test/x", "# words \\\ngit+https://example.test/x", "# words\x0cgit+https://example.test/x", "# words\u2028git+https://example.test/x", "a\rgit+https://example.test/x",
		"${NEED_TEST_NAME}", "${NEED_TEST_GONE}", "# coding: utf-7\na", "\n#coding=utf-16\na", "\xff", "a\x00",
	} {
		if err := check(text); err == nil || !strings.Contains(err.Error(), "--allow-source") {
			t.Errorf("%q: %v", text, err)
		}
	}
	if err := check("a\n\n-r ../bad.txt"); err == nil || !strings.Contains(err.Error(), "bad.txt line 3: git+https://example.test/x can make pip run code") {
		t.Error(err)
	}
	if err := check("\xff\xfea\x00\n\x00.\x00/\x00b\x00"); err == nil || !strings.Contains(err.Error(), "line 2: ./b") {
		t.Errorf("a file from PowerShell: %v", err)
	}
	many := map[string]string{}
	for i := range maxNeedFiles + 1 {
		many[fmt.Sprintf("%d.txt", i)] = fmt.Sprintf("-r %d.txt\n", i+1)
	}
	if err := checkNeeds([]string{filepath.Join(scanFiles(t, many), "0.txt")}); err == nil || !strings.Contains(err.Error(), "more than 100") {
		t.Error(err)
	}
}

// The words behind pip install, without pip.
func TestWordsOfPip(t *testing.T) {
	t.Setenv("PIP_REQUIREMENT", "")
	t.Setenv("PIP_CONSTRAINT", "")
	t.Chdir(scanFiles(t, map[string]string{"good.txt": "flask\n", "bad.txt": "./x\n"}))
	try := func(sources bool, words ...string) error {
		return (&plannedInstall{name: "pip", sources: sources, words: append([]string{"install"}, words...)}).readPip()
	}
	for _, words := range [][]string{
		{"flask"}, {"."}, {"-e", "."}, {"-r", "good.txt"}, {"-Ur", "good.txt"}, {"-U", "flask", "-t", "bad.txt"}, {"--index-url", "https://example.test/simple", "flask"}, {"-i", "https://example.test/simple", "flask"},
		{"https://example.test/x.whl"}, {"https://example.test/x.whl#sha256=1"}, {"--requirement=good.txt", "--constraint", "good.txt"}, {"--only-binary=:all:", "flask"},
	} {
		if err := try(false, words...); err != nil {
			t.Errorf("%q: %v", words, err)
		}
	}
	for _, words := range [][]string{
		{"-r", "bad.txt"}, {"-rbad.txt"}, {"-Uqr", "bad.txt"}, {"--requirement", "bad.txt"}, {"--requirem=bad.txt"}, {"--constraint=bad.txt"}, {"-c", "bad.txt", "flask"}, {"-r", "gone.txt"}, {"-r", "https://example.test/r.txt"},
		{"-egit+https://example.test/x"}, {"--editable=git+https://example.test/x"}, {"https://example.test/x"}, {"-U", "https://example.test/x"}, {"https://example.test/x.tar.gz?a=1"}, {"https://example.test/x.whl;a"}, {"./x.tar.gz[a]"},
		{"--only-binary", ":none:", "flask"}, {"--group", "dev"},
	} {
		if err := try(false, words...); err == nil || !strings.Contains(err.Error(), "--allow-source") {
			t.Errorf("%q: %v", words, err)
		}
		if err := try(true, words...); err != nil {
			t.Errorf("%q with --allow-source: %v", words, err)
		}
	}
	t.Setenv("PIP_CONSTRAINT", "good.txt bad.txt")
	if err := try(false, "flask"); err == nil || !strings.Contains(err.Error(), "bad.txt line 1") {
		t.Error(err)
	}
}

func TestLookAlikesInProject(t *testing.T) {
	dir := scanFiles(t, map[string]string{
		"package.json":          `{"dependencies":{"lodahs":"^4","react":"18","mine":"file:../expres","sane":"npm:axois@1"},"devDependencies":{"css-loader":"1","ts-jest":"1"}}`,
		"pyproject.toml":        "[project]\nname = \"reqeusts\"\ndependencies = [\n  \"requets>=2\", # words\n  'numpy[extra]',\n]\n[project.optional-dependencies]\na = [\"djnago\"]\n[tool.poetry.dependencies]\npython = \"^3\"\npandsa = \"1\"\n[tool.other]\nflaks = 1\n",
		"requirements.txt":      "# words\nFlaks==1.0\nwatchdog\n-r other.txt\n",
		"lock/requirements.txt": "fastapii==1.0\n    # via x\n",
	})
	p, err := exposure.ScanProject(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range lookAlikes(p) {
		got = append(got, l.Name+" "+l.Known)
	}
	slices.Sort(got)
	if want := []string{"axois axios", "djnago django", "flaks flask", "lodahs lodash", "pandsa pandas", "requets requests"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
