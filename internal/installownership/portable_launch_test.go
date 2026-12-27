//go:build windows || linux || darwin

package installownership

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Build two tiny, network-free fixture programs. Leave the old image running
// through the actual filesystem swap and probe the new image by installed path.
func TestPortableOpenImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	main, _ := archiveNames()
	variants := map[string][]byte{}
	for _, v := range []string{"v1.2.3", "v1.2.4"} {
		file := filepath.Join(t.TempDir(), main)
		build := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-mod=readonly", "-ldflags", "-X main.version="+v, "-o", file, "./testdata/standalone")
		build.Env = append(os.Environ(), "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v %s", v, err, output)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		variants[v] = data
	}
	for _, want := range []string{"v1.2.4", "v9.9.9"} {
		t.Run(want, func(t *testing.T) {
			_, path := portableFixture(t)
			if err := os.WriteFile(path, variants["v1.2.3"], 0700); err != nil {
				t.Fatal(err)
			}
			old := exec.CommandContext(ctx, path)
			stdin, err := old.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := old.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = old.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				stdin.Close()
				if err := old.Wait(); err != nil {
					t.Error(err)
				}
			}()
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || strings.TrimSpace(line) != "1sec v1.2.3" {
				t.Fatal("old program did not launch", line, err)
			}
			u, err := beginPortable(path)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			if err = u.VerifyCurrent(bytes.NewReader(variants["v1.2.3"])); err != nil {
				t.Fatal(err)
			}
			launched := false
			err = u.Apply(bytes.NewReader(variants["v1.2.4"]), func(p string) error {
				out, e := exec.CommandContext(ctx, p, "--version").Output()
				if e != nil {
					return e
				}
				actual := strings.TrimSpace(string(out))
				if actual != "1sec v1.2.4" {
					t.Errorf("replacement process: %q", actual)
				}
				launched = true
				if actual != "1sec "+want {
					return fmt.Errorf("version mismatch")
				}
				return nil
			})
			if !launched || (err == nil) != (want == "v1.2.4") {
				t.Fatalf("replacement launched=%v: %v", launched, err)
			}
			installed := "v1.2.4"
			if err != nil {
				installed = "v1.2.3"
			}
			out, err := exec.CommandContext(ctx, path, "--version").Output()
			if err != nil || strings.TrimSpace(string(out)) != "1sec "+installed {
				t.Fatalf("installed result %q: %v", out, err)
			}
			if u.Backup != "" {
				retained, e := os.ReadFile(u.Backup)
				if e != nil || !bytes.Equal(retained, variants["v1.2.3"]) {
					t.Error("bad backup", e)
				}
				t.Log("OS retained previous image while in use")
			}
			if _, err = io.WriteString(stdin, "still running"); err != nil {
				t.Error(err)
			}
		})
	}
}
