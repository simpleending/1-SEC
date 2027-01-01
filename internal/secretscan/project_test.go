package secretscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// gitIn runs the real git in a folder of this test, without the settings of
// this computer.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GIT_") {
			env = append(env, v)
		}
	}
	env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(t.TempDir(), "none"), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	var out []byte
	var err error
	for try := 0; try < 5; try++ {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, env
		// A virus scanner on Windows may hold a new file for a moment.
		if out, err = cmd.CombinedOutput(); err == nil || runtime.GOOS != "windows" || !strings.Contains(string(out), "Permission denied") {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func commitAll(t *testing.T, dir, message string) string {
	t.Helper()
	gitIn(t, dir, "add", "-A", "-f")
	gitIn(t, dir, "commit", "-q", "-m", message)
	return gitIn(t, dir, "rev-parse", "HEAD")
}

func scanOK(t *testing.T, dir string, o Options) *Report {
	t.Helper()
	r, err := Scan(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHistory(t *testing.T) {
	for _, packed := range []bool{false, true} {
		dir := t.TempDir()
		gitIn(t, dir, "init", "-q", "-b", "main")
		still, gone, branch, said, tagged := githubToken("gh"+"p_"), githubToken("gh"+"p_"), githubToken("gh"+"o_"), githubToken("gh"+"s_"), githubToken("gh"+"u_")
		long := strings.Repeat("a line that stays the same in every version\n", 3000)
		write(t, dir, map[string]string{"src/a.txt": long + "\nkey " + still + "\n", "ok.txt": "fine\n"})
		first := commitAll(t, dir, "one")
		write(t, dir, map[string]string{"src/b.txt": long + "\nkey = " + gone + "\n"})
		second := commitAll(t, dir, "two")
		write(t, dir, map[string]string{"src/b.txt": long + "\nkey = from the vault\n"})
		commitAll(t, dir, "three, with "+said)
		gitIn(t, dir, "checkout", "-q", "-b", "side")
		write(t, dir, map[string]string{"c.txt": branch})
		commitAll(t, dir, "four")
		gitIn(t, dir, "checkout", "-q", "--detach", "main")
		write(t, dir, map[string]string{"d.txt": tagged})
		commitAll(t, dir, "five")
		gitIn(t, dir, "tag", "-a", "v1", "-m", "tag")
		gitIn(t, dir, "checkout", "-q", "main")
		if packed {
			gitIn(t, dir, "gc", "-q", "--aggressive", "--prune=now")
			if left, _ := filepath.Glob(filepath.Join(dir, ".git", "objects", "??")); len(left) > 0 {
				t.Fatal("not packed", left)
			}
		}
		if r := scanOK(t, dir, Options{}); len(r.Findings) != 1 || r.Findings[0].Places[0] != (Place{File: "src/a.txt", Line: 3002}) || r.Findings[0].Untracked {
			t.Errorf("packed %v: without the history: %+v", packed, r.Findings)
		}
		r := scanOK(t, dir, Options{History: true})
		if len(r.Findings) != 5 || r.Commits != 5 || len(r.Unchecked) != 0 {
			t.Fatalf("packed %v: %+v %v, %d commits", packed, r.Findings, r.Unchecked, r.Commits)
		}
		for _, f := range r.Findings {
			switch p := f.Places[0]; p.File {
			case "src/a.txt":
				if f.Gone || len(f.Places) != 2 || f.Places[1].Commit != first {
					t.Errorf("%+v", f)
				}
			case "src/b.txt":
				if !f.Gone || p.Commit != second || p.Line != 3002 {
					t.Errorf("%+v, want commit %s", f, second)
				}
			case "c.txt", "d.txt", "commit message":
				if !f.Gone {
					t.Errorf("%+v", f)
				}
			default:
				t.Errorf("%+v", f)
			}
		}
		text := fmt.Sprintf("%+v", r)
		data, _ := json.Marshal(r)
		for _, secret := range []string{still, gone, branch, said, tagged} {
			if strings.Contains(text+string(data), secret[4:12]) {
				t.Error("a part of a secret is in the result")
			}
		}
	}
}

func TestHistoryThatCannotBeRead(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if _, err := Scan(dir, Options{History: true}); err == nil {
		t.Error("a folder without Git has a clean history")
	}
	gitIn(t, dir, "init", "-q")
	write(t, dir, map[string]string{"a.txt": "x\n"})
	commitAll(t, dir, "one")
	write(t, dir, map[string]string{"b.txt": "y\n"})
	commitAll(t, dir, "two")
	if r := scanOK(t, dir, Options{History: true}); len(r.Unchecked) != 0 {
		t.Fatal(r.Unchecked)
	}
	// A short copy of the history says that it is short.
	short := filepath.Join(outside, "short")
	gitIn(t, outside, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(dir), short)
	if r := scanOK(t, short, Options{History: true}); len(r.Unchecked) != 1 || r.Commits != 1 {
		t.Error(r.Unchecked, r.Commits)
	}
	// A missing object is counted.
	blob := gitIn(t, dir, "rev-parse", "HEAD:b.txt")
	file := filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])
	_ = os.Chmod(file, 0o600)
	for _, data := range [][]byte{[]byte("no zlib"), nil} {
		if data == nil {
			_ = os.Remove(file)
		} else if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if r := scanOK(t, dir, Options{History: true}); len(r.Unchecked) != 1 || !strings.Contains(r.Unchecked[0].Reason, "1 file versions") {
			t.Error(r.Unchecked)
		}
	}
	other := filepath.Join(outside, "sha256")
	gitIn(t, outside, "init", "-q", "--object-format=sha256", other)
	if r := scanOK(t, other, Options{History: true}); len(r.Unchecked) != 1 || !strings.Contains(r.Unchecked[0].Reason, "SHA-256") {
		t.Error(r.Unchecked)
	}
}

// A strange folder must not make this program read another project.
func TestGitFileThatLeadsElsewhere(t *testing.T) {
	dir, strange := t.TempDir(), t.TempDir()
	gitIn(t, dir, "init", "-q")
	token := githubToken("gh" + "p_")
	write(t, dir, map[string]string{"a.txt": token})
	commitAll(t, dir, "one")
	write(t, strange, map[string]string{".git": "gitdir: " + filepath.ToSlash(filepath.Join(dir, ".git")) + "\n"})
	if r := scanOK(t, strange, Options{History: true}); len(r.Findings) != 0 || len(r.Unchecked) != 1 {
		t.Errorf("%+v", r)
	}
	if _, err := Scan(strange, Options{Staged: true}); err == nil {
		t.Error("the staged files of another project were read")
	}
	// A second working copy that Git made is fine.
	second := filepath.Join(t.TempDir(), "second")
	gitIn(t, dir, "worktree", "add", "-q", second)
	if r := scanOK(t, second, Options{History: true}); len(r.Findings) != 1 || len(r.Unchecked) != 0 || r.Commits != 1 {
		t.Errorf("%+v", r)
	}
	write(t, second, map[string]string{"new.txt": githubToken("gh" + "p_")})
	gitIn(t, second, "add", "-A")
	if r := scanOK(t, second, Options{Staged: true}); len(r.Findings) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestStaged(t *testing.T) {
	for _, version := range []string{"2", "4"} {
		dir := t.TempDir()
		gitIn(t, dir, "init", "-q")
		gitIn(t, dir, "config", "index.version", version)
		old, fresh := githubToken("gh"+"p_"), githubToken("gh"+"p_")
		write(t, dir, map[string]string{"a.txt": "key " + old + "\n", "deep/er/b.txt": "x", "deep/er/c.txt": "x"})
		gitIn(t, dir, "add", "-A")
		if r := scanOK(t, dir, Options{Staged: true}); len(r.Findings) != 1 || r.Files != 3 {
			t.Errorf("first commit: %+v", r)
		}
		commitAll(t, dir, "one")
		write(t, dir, map[string]string{"a.txt": "key " + old + "\nmore\n", "later.txt": fresh})
		gitIn(t, dir, "add", "a.txt")
		if r := scanOK(t, dir, Options{Staged: true}); len(r.Findings) != 0 || r.Files != 1 {
			t.Errorf("an old secret stops every commit: %+v", r)
		}
		write(t, dir, map[string]string{"deep/er/c.txt": "x\n" + fresh})
		gitIn(t, dir, "add", "deep")
		r := scanOK(t, dir, Options{Staged: true})
		if len(r.Findings) != 1 || r.Findings[0].Places[0] != (Place{File: "deep/er/c.txt", Line: 2}) {
			t.Errorf("index version %s: %+v", version, r)
		}
		// A looked-at secret is counted, not listed.
		list := filepath.Join(t.TempDir(), "known")
		if err := WriteKnown(list, "revoked", r.Findings); err != nil {
			t.Fatal(err)
		}
		known, err := ReadKnown(list)
		if err != nil {
			t.Fatal(err)
		}
		if r := scanOK(t, dir, Options{Staged: true, Known: known}); len(r.Findings) != 0 || r.Known != 1 {
			t.Errorf("%+v", r)
		}
		if data, _ := os.ReadFile(list); bytes.Contains(data, []byte(fresh[4:12])) {
			t.Error("the list holds a part of the secret")
		}
		if WriteKnown(list, "again", nil) == nil {
			t.Error("a list was replaced")
		}
	}
	for _, bad := range []string{"0123456789abcdef0123", "password = x", "0123456789abcdef012g why"} {
		list := filepath.Join(t.TempDir(), "known")
		_ = os.WriteFile(list, []byte(bad), 0o600)
		if _, err := ReadKnown(list); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestHookStopsACommit(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	program := filepath.Join(t.TempDir(), "my tool")
	// This stands in for the real program: it fails when it is called as written.
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho \"called with $*\" >&2\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	where, err := InstallHook(dir, program)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(where); err != nil || runtime.GOOS != "windows" && info.Mode()&0o100 == 0 {
		t.Error("the hook cannot be run", err)
	}
	write(t, dir, map[string]string{"a.txt": "x"})
	gitIn(t, dir, "add", "-A")
	cmd := exec.Command("git", "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-m", "x")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "called with scan secrets --staged .") {
		t.Errorf("%v %s", err, out)
	}
	if _, err := InstallHook(dir, program); err == nil || !strings.Contains(err.Error(), "already") {
		t.Error("a hook was replaced", err)
	}
	other := t.TempDir()
	gitIn(t, other, "init", "-q")
	gitIn(t, other, "config", "core.hooksPath", "elsewhere")
	if _, err := InstallHook(other, program); err == nil {
		t.Error("a hook was written where Git does not look")
	}
	if _, err := InstallHook(t.TempDir(), program); err == nil {
		t.Error("a hook without Git")
	}
}

func TestFolderLimits(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	token := githubToken("gh" + "p_")
	write(t, outside, map[string]string{"a.txt": token})
	write(t, dir, map[string]string{"node_modules/x/a.txt": token, "skip/a.txt": token, "image.png": "\x89PNG\x00" + token, strings.Repeat("d/", maxDepth+2) + "a.txt": token,
		"large.txt": strings.Repeat("x\n", maxFile/2+1), "large.bin": "\x00" + strings.Repeat("x", maxFile)})
	links := 0
	if os.Symlink(outside, filepath.Join(dir, "away")) == nil {
		links++
	}
	r := scanOK(t, dir, Options{Exclude: []string{"skip"}})
	if len(r.Findings) != 0 || r.Skipped != 2 || r.Binary != 2 || r.Links != links || len(r.Unchecked) != 2 {
		t.Errorf("%+v", r)
	}
	many := strings.Builder{}
	for range maxHitsInText + 10 {
		many.WriteString(githubToken("gh"+"p_") + "\n")
	}
	write(t, dir, map[string]string{"many.txt": many.String()})
	if r = scanOK(t, filepath.Join(dir, "many.txt"), Options{}); len(r.Findings) != maxHitsInText || len(r.Unchecked) != 1 {
		t.Errorf("%d found, %v", len(r.Findings), r.Unchecked)
	}
}

func FuzzGitData(f *testing.F) {
	f.Add([]byte("DIRC\x00\x00\x00\x02\x00\x00\x00\x01"), []byte("\x05\x05\x05hello"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		_, _ = readIndex(a)
		_, _ = parseTree(a)
		if out, err := applyDelta(a, b); err == nil && len(out) > maxObject {
			t.Error("too large")
		}
	})
}
