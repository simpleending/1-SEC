//go:build windows || linux || darwin

package installownership

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func portableFixture(t *testing.T) (string, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, "1sec example")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name, _ := archiveNames()
	for _, n := range []string{name, "README.md", "install.sh", "settings.yaml", "history.db"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("fixture-"+n), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return home, filepath.Join(dir, name)
}

func TestV071PortableEligibility(t *testing.T) {
	for _, scenario := range []string{"standalone", "not-home", "managed", "sidecar", "bundle", "guard", "missing-document", "wrong-name", "hard-link"} {
		t.Run(scenario, func(t *testing.T) {
			home, path := portableFixture(t)
			dir := filepath.Dir(path)
			_, sidecar := archiveNames()
			block := map[string]string{"managed": ".1sec-managed-install-v1", "guard": ".1sec-install-operation-v1", "sidecar": sidecar, "bundle": "BUNDLE.md"}
			if n := block[scenario]; n != "" {
				if err := os.WriteFile(filepath.Join(dir, n), []byte("exists"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "not-home":
				home = t.TempDir()
			case "wrong-name":
				path = filepath.Join(dir, "not-1sec")
			case "missing-document":
				if err := os.Remove(filepath.Join(dir, "README.md")); err != nil {
					t.Fatal(err)
				}
			case "hard-link":
				if err := os.Link(path, filepath.Join(dir, "additional-link")); err != nil {
					t.Fatal(err)
				}
				if u, err := beginPortable(path); err == nil {
					u.Close()
					t.Fatal("accepted a hard link")
				}
				return
			}
			if err := portableLocation(home, path); (err == nil) != (scenario == "standalone") {
				t.Fatalf("eligible=%v, err=%v", err == nil, err)
			}
		})
	}
}

type failedSource struct{}

func (failedSource) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestV071PortableTransaction(t *testing.T) {
	for _, scenario := range []string{"success", "restart-failed", "wrong-current", "not-verified", "busy", "empty", "read-error", "sidecar-added", "second-update"} {
		t.Run(scenario, func(t *testing.T) {
			_, path := portableFixture(t)
			dir := filepath.Dir(path)
			main, side := archiveNames()
			original := "fixture-" + main
			if scenario == "busy" {
				f, err := lockProgram(path, false)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if u, err := beginPortable(path); !errors.Is(err, ErrBusy) {
					if u != nil {
						u.Close()
					}
					t.Fatalf("busy program accepted: %v", err)
				}
				return
			}
			u, err := beginPortable(path)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			if scenario == "second-update" {
				second, err := beginPortable(path)
				if second != nil {
					second.Close()
				}
				if !errors.Is(err, ErrBusy) {
					t.Errorf("second updater: %v", err)
				}
				return
			}
			if scenario != "not-verified" {
				match := original
				if scenario == "wrong-current" {
					match = "edited"
				}
				err = u.VerifyCurrent(strings.NewReader(match))
				if (err != nil) != (scenario == "wrong-current") {
					t.Fatal(err)
				}
			}
			var source io.Reader = strings.NewReader("replacement")
			switch scenario {
			case "sidecar-added":
				if err := os.WriteFile(filepath.Join(dir, side), []byte("added"), 0700); err != nil {
					t.Fatal(err)
				}
			case "empty":
				source = strings.NewReader("")
			case "read-error":
				source = failedSource{}
			}
			launches := 0
			err = u.Apply(source, func(name string) error {
				launches++
				got, err := os.ReadFile(name)
				if name != path || err != nil || string(got) != "replacement" {
					t.Fatalf("launched wrong path or content: %v", err)
				}
				f, busy := lockProgram(path, false)
				if f != nil {
					f.Close()
				}
				if !errors.Is(busy, ErrBusy) {
					t.Error("replacement unlocked before confirmation", busy)
				}
				if scenario == "restart-failed" {
					return errors.New("fixture did not start")
				}
				return nil
			})
			if (err == nil) != (scenario == "success") || (launches == 1) != (scenario == "success" || scenario == "restart-failed") {
				t.Fatalf("launches=%d, err=%v", launches, err)
			}
			want := original
			if scenario == "success" {
				want = "replacement"
			}
			for n, expected := range map[string]string{main: want, "history.db": "fixture-history.db", "settings.yaml": "fixture-settings.yaml", "README.md": "fixture-README.md", "install.sh": "fixture-install.sh"} {
				b, e := os.ReadFile(filepath.Join(dir, n))
				if e != nil || string(b) != expected {
					t.Errorf("%s: %q, %v", n, b, e)
				}
			}
			if staged, _ := filepath.Glob(filepath.Join(dir, ".1sec-update-*")); len(staged) != 0 {
				t.Error("orphaned stage", staged)
			}
		})
	}
}

func TestV071PortableChangeWhileDownloading(t *testing.T) {
	_, path := portableFixture(t)
	main, _ := archiveNames()
	u, err := beginPortable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err = u.VerifyCurrent(strings.NewReader("fixture-" + main)); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("edited"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = u.Apply(strings.NewReader("replacement"), func(string) error {
		t.Fatal("launched a file after its identity changed")
		return nil
	}); !errors.Is(err, errCurrent) {
		t.Fatal(err)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "edited" {
		t.Fatal("modified program was overwritten", e)
	}
}
