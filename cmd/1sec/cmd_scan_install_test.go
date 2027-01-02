package main

import (
	"bytes"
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
	for _, word := range []string{"git+https://example.test/x", "x @ https://example.test/x.whl", "./x.tar.gz", "https://example.test/x.zip#sha256=1", "--no-binary=x", "--"} {
		if code, ran, text := run("--allow-unchecked", "pip3", "install", word); code != 1 || ran != "" {
			t.Error(word, code, ran, text)
		}
	}
	if code, _, _ := run("pip3", "--proxy", "x", "install", "good"); code != 1 {
		t.Error("words before install were accepted")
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
