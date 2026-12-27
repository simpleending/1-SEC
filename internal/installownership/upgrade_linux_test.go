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
