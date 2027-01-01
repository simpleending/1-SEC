package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func knownBad(t *testing.T, path string) KnownBadFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path) // on Windows only an open file knows its number at once
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return KnownBadFile{Path: path, Info: info, SHA256: hex.EncodeToString(sum[:])}
}

func realDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func badFileAlert(f *KnownBadFile) *Alert {
	a := NewAlert(NewSecurityEvent("runtime_watcher", "process_start", SeverityCritical, "x"), "Known Malicious File", "x")
	a.Type = "known_malicious_file"
	a.Metadata["path"] = "/somewhere/else"
	if f != nil {
		a.NameKnownBadFile(*f)
	}
	return a
}

func TestKnownBadFileIsMovedOnlyByPolicy(t *testing.T) {
	for _, mode := range []string{"on", "global dry run", "policy dry run", "action dry run", "no policy", "other tool"} {
		t.Run(mode, func(t *testing.T) {
			dir := realDir(t)
			path := filepath.Join(dir, "sample.txt")
			write(t, path, "harmless stand-in")
			f := knownBad(t, path)
			re := testResponseEngine(t, enforcementConfig("", mode == "global dry run"))
			defer re.Stop()
			rule := ResponseRule{Action: ActionQuarantineFile, SkipApproval: true, DryRun: mode == "action dry run", Params: map[string]string{"quarantine_dir": filepath.Join(dir, "private")}}
			if mode != "no policy" {
				re.policies["runtime_watcher"] = &ResponsePolicy{Enabled: true, DryRun: mode == "policy dry run", Actions: []ResponseRule{rule}}
			}
			a := badFileAlert(&f)
			if mode == "other tool" { // it names the same file, but this engine did not read it
				a = badFileAlert(nil)
				a.Metadata["file_path"], a.Metadata["sha256"] = path, f.SHA256
			}
			re.handleAlert(a)
			_, err := os.Lstat(path)
			if moved := os.IsNotExist(err); moved != (mode == "on") {
				t.Fatalf("moved=%v: %+v", moved, re.GetRecords(1, ""))
			}
			got := re.GetRecords(1, "runtime_watcher")
			if mode != "on" {
				if len(got) == 1 && got[0].Status == ActionStatusSuccess {
					t.Fatalf("%+v", got[0])
				}
				return
			}
			if len(got) != 1 || got[0].Target != path || !got[0].FileMoveObserved {
				t.Fatalf("%+v", got)
			}
			receipt, err := re.RollbackRecord(got[0].ID, false)
			if data, readErr := os.ReadFile(path); err != nil || receipt.Effect != "verified" || readErr != nil || string(data) != "harmless stand-in" {
				t.Fatal(receipt, err, readErr)
			}
		})
	}
}

func TestOnlyTheCheckedFileIsMoved(t *testing.T) {
	const text = "harmless stand-in"
	for name, change := range map[string]func(t *testing.T, f *KnownBadFile){
		"same size, other content": func(t *testing.T, f *KnownBadFile) { write(t, f.Path, "HARMLESS STAND-IN") },
		"longer":                   func(t *testing.T, f *KnownBadFile) { write(t, f.Path, text+"!") },
		"another file with the same content": func(t *testing.T, f *KnownBadFile) {
			write(t, f.Path+"2", text)
			if err := os.Rename(f.Path+"2", f.Path); err != nil {
				t.Fatal(err)
			}
		},
		"gone": func(t *testing.T, f *KnownBadFile) { _ = os.Remove(f.Path) },
		"second name": func(t *testing.T, f *KnownBadFile) {
			if err := os.Link(f.Path, f.Path+"2"); err != nil {
				t.Skip(err)
			}
		},
		"folder": func(t *testing.T, f *KnownBadFile) {
			_ = os.Remove(f.Path)
			if err := os.Mkdir(f.Path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"link": func(t *testing.T, f *KnownBadFile) {
			if err := os.Rename(f.Path, f.Path+"2"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.Path+"2", f.Path); err != nil {
				t.Skip(err)
			}
		},
		"linked folder": func(t *testing.T, f *KnownBadFile) {
			dir := filepath.Dir(f.Path)
			if err := os.Rename(dir, dir+"2"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dir+"2", dir); err != nil {
				t.Skip(err)
			}
		},
		"already there": func(t *testing.T, f *KnownBadFile) {
			private := filepath.Join(filepath.Dir(filepath.Dir(f.Path)), "private")
			if err := os.Mkdir(private, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(private, "file")
			if err := os.Rename(f.Path, path); err != nil {
				t.Fatal(err)
			}
			f.Path = path
		},
		"package":       func(_ *testing.T, f *KnownBadFile) { f.Keep = "the file belongs to package x" },
		"no checksum":   func(_ *testing.T, f *KnownBadFile) { f.SHA256 = "" },
		"relative path": func(_ *testing.T, f *KnownBadFile) { f.Path = "file" },
		"dots":          func(_ *testing.T, f *KnownBadFile) { f.Path = filepath.Dir(f.Path) + "/../files/file" },
	} {
		t.Run(name, func(t *testing.T) {
			root := realDir(t)
			if err := os.Mkdir(filepath.Join(root, "files"), 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "files", "file")
			write(t, path, text)
			f := knownBad(t, path)
			change(t, &f)
			private := filepath.Join(root, "private")
			_, _, err := quarantineKnownBad(context.Background(), &f, private)
			stored, _ := os.ReadDir(private)
			if name == "already there" && len(stored) == 1 {
				stored = nil
			}
			if err == nil || len(stored) != 0 {
				t.Fatalf("moved: %v, %d files", err, len(stored))
			}
		})
	}
}

// Somebody can put another file under the name between the check and the move.
func TestANameThatChangesHandsIsPutBack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows moves the open file and keeps others from replacing it")
	}
	dir := realDir(t)
	path, private := filepath.Join(dir, "file"), filepath.Join(dir, "private")
	write(t, path, "harmless stand-in")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"move", "remove"} {
		h, err := holdFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		write(t, path, "somebody else's work")
		if step == "move" {
			err = h.moveTo(filepath.Join(private, "x"))
		} else {
			err = h.remove()
		}
		h.close()
		data, readErr := os.ReadFile(path)
		left, _ := os.ReadDir(private)
		if !errors.Is(err, errNotTheFile) || readErr != nil || string(data) != "somebody else's work" || len(left) != 0 {
			t.Fatalf("%s: %v %v %q %d", step, err, readErr, data, len(left))
		}
	}
}

func TestAWriterKeepsTheFileOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("other systems check again after the move")
	}
	dir := realDir(t)
	path := filepath.Join(dir, "file")
	write(t, path, "harmless stand-in")
	f := knownBad(t, path)
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, _, err := quarantineKnownBad(context.Background(), &f, filepath.Join(dir, "private")); err == nil {
		t.Fatal("moved a file that somebody can still write to")
	}
}

func TestCopyToAnotherVolumeAndBack(t *testing.T) {
	dir := realDir(t)
	path, private := filepath.Join(dir, "file"), filepath.Join(dir, "private")
	write(t, path, "harmless stand-in")
	f := knownBad(t, path)
	if err := prepareQuarantine(private); err != nil {
		t.Fatal(err)
	}
	copied := func(sum string) (*moveReceipt, error) {
		h, err := holdFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer h.close()
		info, _ := h.file.Stat()
		m := &moveReceipt{original: path, stored: filepath.Join(private, "x"), identity: info, copied: true}
		err = h.copyAway(context.Background(), m, sum)
		h.close()
		m.digest, m.measured = m.measure(context.Background(), m.stored)
		return m, err
	}
	if _, err := copied(strings.Repeat("0", 64)); err == nil {
		t.Fatal("copied a file with another checksum")
	}
	if left, _ := os.ReadDir(private); len(left) != 0 {
		t.Fatal("a wrong copy stayed")
	}
	m, err := copied(f.SHA256)
	if _, gone := os.Lstat(path); err != nil || !os.IsNotExist(gone) || !m.measured {
		t.Fatal(err, gone, m.measured)
	}
	write(t, path, "a new file")
	if err := m.restore(); err == nil {
		t.Fatal("replaced a new file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := m.restore(); err != nil || !m.restored() {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "harmless stand-in" {
		t.Fatalf("%q", data)
	}
}

func TestFilesThatStay(t *testing.T) {
	path := filepath.Join(realDir(t), "file")
	write(t, path, "x")
	f := knownBad(t, path)
	for goos, paths := range map[string]map[string]bool{
		"linux":   {"/usr/bin/ls": true, "/lib/x.so": true, "/etc/cron.d/x": true, "/boot/vmlinuz": true, "/usr/local/bin/x": false, "/tmp/x": false, "/home/a/x": false, "/usr/local/../bin/ls": true, "/tmp/../etc/x": true, "/etc/app..conf": true, "/tmp/a..b": false},
		"windows": {`C:\Windows\System32\cmd.exe`: true, `c:\windows\x.exe`: true, `C:\Windows\Temp\x.exe`: false, `C:\Users\a\Downloads\x.exe`: false, `D:\x.exe`: false},
		"darwin":  {"/System/Library/x": true, "/usr/bin/ls": true, "/private/etc/hosts": true, "/Users/a/x": false, "/private/tmp/x": false},
	} {
		for p, stays := range paths {
			f.Path = p
			if got := keepFile(&f, goos) != ""; got != stays {
				t.Errorf("%s %s: %v", goos, p, got)
			}
		}
	}
	self := knownBad(t, os.Args[0])
	if self.Kept() == "" {
		t.Error("the engine would move itself")
	}
}

// A listed file is malicious wherever it is. A rule can be wrong about a program
// of the system, and a package is repaired with the package manager.
func TestWhatMayBeStopped(t *testing.T) {
	path := filepath.Join(realDir(t), "file")
	write(t, path, "x")
	f := knownBad(t, path)
	system := "/usr/bin/x"
	if runtime.GOOS == "windows" {
		system = `C:\Windows\x.exe`
	}
	for _, c := range []struct {
		path, keep   string
		listed, want bool
	}{{path, "", true, true}, {path, "", false, true}, {system, "", true, true}, {system, "", false, false}, {system, "the file belongs to package x", true, false}} {
		f.Path, f.Keep = c.path, c.keep
		if got := f.MayStop(c.listed); got != c.want {
			t.Errorf("%+v: %t", c, got)
		}
	}
	if self := knownBad(t, os.Args[0]); self.MayStop(true) {
		t.Error("the engine would stop itself")
	}
}

// Whoever owns the folder can put a link in its place while an administrator
// takes the move back. The file must not land where the link points.
func TestAnUndoFollowsNoLink(t *testing.T) {
	for _, copied := range []bool{false, true} {
		dir := realDir(t)
		home, private, other := filepath.Join(dir, "home"), filepath.Join(dir, "private"), filepath.Join(dir, "other")
		for _, d := range []string{home, other} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := prepareQuarantine(private); err != nil {
			t.Fatal(err)
		}
		m := &moveReceipt{original: filepath.Join(home, "file"), stored: filepath.Join(private, "x"), copied: copied}
		write(t, m.stored, "harmless stand-in")
		var err error
		if m.identity, err = observedRegular(m.stored); err != nil {
			t.Fatal(err)
		}
		m.owner = m.identity
		if m.digest, m.measured = m.measure(context.Background(), m.stored); !m.measured {
			t.Fatal("not measured")
		}
		to, err := holdPlace(m.original)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(home, home+"2"); err != nil {
			to.close() // Windows keeps the open folder where it is
			if runtime.GOOS != "windows" {
				t.Fatal(err)
			}
			if err := m.restore(); err != nil || !m.restored() {
				t.Fatal(err)
			}
			continue
		}
		if err := os.Symlink(other, home); err != nil {
			t.Fatal(err)
		}
		if copied {
			err = m.copyBack(to)
		} else {
			err = to.link(m.stored)
		}
		to.close()
		if left, _ := os.ReadDir(other); len(left) != 0 || (err == nil) == copied {
			t.Fatalf("copied=%t: %v, %d files where the link points", copied, err, len(left))
		}
		if err := m.restore(); err == nil {
			t.Fatal("went through a link")
		}
		if data, err := os.ReadFile(m.stored); err != nil || string(data) != "harmless stand-in" {
			t.Fatalf("the quarantine lost the file: %v", err)
		}
	}
}

func TestStopAndMoveARunningProgram(t *testing.T) {
	run, ended := sleeper(t)
	f := knownBad(t, run.Path)
	dir := realDir(t)
	a := badFileAlert(&f)
	a.NameProcess(run, true)
	re := testResponseEngine(t, enforcementConfig("", false))
	defer re.Stop()
	re.policies["runtime_watcher"] = &ResponsePolicy{Enabled: true, Actions: []ResponseRule{{Action: ActionKillProcess, SkipApproval: true},
		{Action: ActionQuarantineFile, SkipApproval: true, Params: map[string]string{"quarantine_dir": filepath.Join(dir, "private")}}}}
	re.handleAlert(a)
	gone(t, ended)
	if _, err := os.Lstat(run.Path); !os.IsNotExist(err) {
		for _, r := range re.GetRecords(5, "") {
			t.Logf("%+v", *r)
		}
		t.Fatal("the file stayed")
	}
	// Without proof about the program, the same policy stops nothing.
	b := badFileAlert(&f)
	b.Metadata["process_id"], b.Metadata["process_name"] = "4242", "x"
	if _, _, err := (&KillProcessExecutor{}).Execute(context.Background(), b, ResponseRule{}, zerolog.Nop()); err == nil {
		t.Fatal("stopped an unproven program")
	}
}

func TestARunningProgramFileCanMove(t *testing.T) {
	run, _ := sleeper(t)
	f := knownBad(t, run.Path)
	if _, _, err := quarantineKnownBad(context.Background(), &f, filepath.Join(realDir(t), "private")); err != nil {
		t.Fatal(err)
	}
}
