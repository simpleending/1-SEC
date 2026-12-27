//go:build linux

package installownership

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestV071ManagedUpgrade(t *testing.T) {
	const replacement = "signed example program"
	for _, scenario := range []string{"success", "version-mismatch", "restart-error", "read-error", "sidecar", "busy", "service", "changed", "wrong-version", "interrupted", "second-check"} {
		t.Run(scenario, func(t *testing.T) {
			p := newPlace(t)
			p.must(p.install())
			retained := filepath.Join(p.dir, "settings.yaml")
			p.must(os.WriteFile(retained, []byte("untouched"), 0600))
			meta, err := openMetadata(p.fd, p.layout, false)
			p.must(err)
			defer unix.Close(meta)
			old, err := openReceipt(meta, p.layout)
			p.must(err)
			var source io.Reader = strings.NewReader(replacement)
			current := "1.2.3"
			var running *os.File
			switch scenario {
			case "sidecar":
				p.must(os.WriteFile(filepath.Join(p.dir, "1sec-engine"), []byte("fixture"), 0700))
			case "read-error":
				source = brokenDownload{}
			case "busy":
				running, err = acquire(meta, p.layout, false, false)
				p.must(err)
			case "changed":
				p.must(os.WriteFile(p.path(), []byte("user replacement"), 0700))
			case "wrong-version":
				current = "1.3.0"
			case "interrupted":
				p.must(os.Mkdir(filepath.Join(p.dir, installGuard), 0700))
			}
			checks, launches := 0, 0
			check := func() error {
				checks++
				if scenario == "service" || scenario == "second-check" && checks == 2 {
					return errors.New("service fixture")
				}
				return nil
			}
			confirm := func(path string) error {
				launches++
				if path != p.path() {
					t.Fatal(path)
				}
				b, e := os.ReadFile(path)
				p.must(e)
				if string(b) != replacement {
					t.Fatal("replacement bytes")
				}
				rec, e := openReceipt(meta, p.layout)
				p.must(e)
				if rec.Version != "1.2.4" {
					t.Fatal("receipt version")
				}
				if scenario == "version-mismatch" || scenario == "restart-error" {
					return errors.New(scenario)
				}
				return nil
			}
			err = upgrade(p.fd, p.layout, current, "1.2.4", source, check, confirm)
			if running != nil {
				p.must(running.Close())
				if !errors.Is(err, ErrBusy) {
					t.Fatal(err)
				}
			}
			if (err == nil) != (scenario == "success") {
				t.Fatal(err)
			}
			if (launches == 1) != (scenario == "success" || scenario == "version-mismatch" || scenario == "restart-error") {
				t.Fatal(launches)
			}
			now, e := openReceipt(meta, p.layout)
			p.must(e)
			if scenario != "success" && now != old {
				t.Fatal("receipt not restored")
			}
			if scenario == "success" && now == old {
				t.Fatal("receipt not advanced")
			}
			if scenario != "changed" {
				_, e = verifyExecutable(p.fd, p.layout, now, true)
				p.must(e)
			}
			b, e := os.ReadFile(retained)
			p.must(e)
			if string(b) != "untouched" {
				t.Fatal("user data changed")
			}
			files, e := os.ReadDir(filepath.Join(p.dir, metadata))
			p.must(e)
			if len(files) != 2 {
				t.Fatalf("unretired staging file %v", files)
			}
			if scenario == "success" {
				_, e = p.uninstall(true)
				p.must(e)
				if _, e = os.Stat(retained); e != nil {
					t.Fatal("uninstall removed user data")
				}
			}
		})
	}
}

func TestV071InterruptedExchange(t *testing.T) {
	for _, phase := range []string{"staged", "binary", "both", "rollback-record", "rollback-both", "cleanup", "modified", "changed-backup"} {
		t.Run(phase, func(t *testing.T) {
			p := newPlace(t)
			p.must(p.install())
			meta, err := openMetadata(p.fd, p.layout, false)
			p.must(err)
			defer unix.Close(meta)
			files, err := stageFiles(meta, p.layout, strings.NewReader("verified next"), "1.2.4")
			p.must(err)
			p.must(prepareExchange(meta, &files))
			swapMain := func() { p.must(unix.Renameat2(meta, pendingProgram, p.fd, executable, unix.RENAME_EXCHANGE)) }
			swapReceipt := func() { p.must(unix.Renameat2(meta, pendingRecord, meta, receiptName, unix.RENAME_EXCHANGE)) }
			if phase != "staged" {
				swapMain()
			}
			if phase == "both" || phase == "cleanup" || strings.HasPrefix(phase, "rollback") {
				swapReceipt()
			}
			if strings.HasPrefix(phase, "rollback") {
				swapReceipt()
			}
			if phase == "rollback-both" {
				swapMain()
			}
			if phase == "cleanup" {
				p.must(unix.Unlinkat(meta, pendingProgram, 0))
			}
			if phase == "modified" || phase == "changed-backup" {
				name := p.path()
				if phase == "changed-backup" {
					name = filepath.Join(p.dir, metadata, pendingProgram)
				}
				p.must(os.WriteFile(name, []byte("unknown bytes"), 0700))
				for _, repair := range []bool{false, true} {
					if _, e := installedReceipt(p.fd, meta, p.layout, repair); e == nil {
						t.Fatal("accepted changed file")
					}
				}
				if b, e := os.ReadFile(name); e != nil || string(b) != "unknown bytes" {
					t.Fatal("changed unrelated content", e)
				}
				return
			}
			want := "1.2.4"
			if phase == "staged" || phase == "rollback-both" {
				want = "v1.2.3"
			}
			for _, repair := range []bool{false, true, true} {
				rec, err := installedReceipt(p.fd, meta, p.layout, repair)
				p.must(err)
				if rec.Version != want {
					t.Fatal(rec.Version, want)
				}
				_, err = verifyExecutable(p.fd, p.layout, rec, true)
				p.must(err)
				_, err = os.Stat(filepath.Join(p.dir, metadata, pendingRecord))
				if os.IsNotExist(err) != repair {
					t.Fatalf("unexpected retirement: %v", err)
				}
			}
			p.must(upgrade(p.fd, p.layout, want, "1.2.5", strings.NewReader("third version"), func() error { return nil }, func(string) error { return nil }))
			_, err = p.uninstall(true)
			p.must(err)
		})
	}
}

func TestV071RecoveryIsReadOnlyUntilApproved(t *testing.T) {
	p := newPlace(t)
	p.must(p.install())
	meta, err := openMetadata(p.fd, p.layout, false)
	p.must(err)
	defer unix.Close(meta)
	files, err := stageFiles(meta, p.layout, strings.NewReader("another version"), "1.2.4")
	p.must(err)
	p.must(prepareExchange(meta, &files))
	p.must(unix.Renameat2(meta, pendingProgram, p.fd, executable, unix.RENAME_EXCHANGE))
	p.must(upgrade(p.fd, p.layout, "1.2.4", "", nil, func() error { return nil }, nil))
	plan, err := p.uninstall(false)
	p.must(err)
	if plan.Removed || plan.Version != "1.2.4" {
		t.Fatal(plan)
	}
	refusal := errors.New("service fixture")
	if _, err = uninstall(p.fd, p.layout, true, func(layout) error { return refusal }); !errors.Is(err, refusal) {
		t.Fatal(err)
	}
	if err = upgrade(p.fd, p.layout, "1.2.4", "1.2.5", strings.NewReader("third"), func() error { return refusal }, nil); !errors.Is(err, refusal) {
		t.Fatal(err)
	}
	previous, err := openReceipt(meta, p.layout)
	p.must(err)
	if previous.Version != "v1.2.3" {
		t.Fatal("preflight changed receipt")
	}
	_, err = verifyProgram(meta, pendingProgram, p.layout, previous, true)
	p.must(err)
	_, err = p.uninstall(true)
	p.must(err)
}

func TestV071FailedRetirementKeepsReceipt(t *testing.T) {
	p := newPlace(t)
	p.must(p.install())
	meta, err := openMetadata(p.fd, p.layout, false)
	p.must(err)
	defer unix.Close(meta)
	files, err := stageFiles(meta, p.layout, strings.NewReader("new"), "1.2.4")
	p.must(err)
	p.must(unix.Renameat2(meta, files.record, meta, pendingRecord, unix.RENAME_NOREPLACE))
	// A directory at the staged path makes file removal fail deterministically.
	p.must(unix.Mkdirat(meta, pendingProgram, 0700))
	if retireExchange(meta, true) == nil {
		t.Fatal("expected refusal")
	}
	rec, err := readReceipt(meta, p.layout, pendingRecord)
	p.must(err)
	if rec.Version != "1.2.4" {
		t.Fatal(rec)
	}
	p.must(unix.Unlinkat(meta, pendingProgram, unix.AT_REMOVEDIR))
	// This is also the state just before the second staging rename.
	active, err := installedReceipt(p.fd, meta, p.layout, true)
	p.must(err)
	if active.Version != "v1.2.3" {
		t.Fatal(active)
	}
	_, err = verifyProgram(meta, files.program, p.layout, rec, true)
	p.must(err)
}
