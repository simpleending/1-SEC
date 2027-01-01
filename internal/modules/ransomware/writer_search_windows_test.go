package ransomware

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The same folder can have a second path: a junction, a drive made with subst,
// or a short name such as RUNNER~1. Windows tells about open files only under
// the full path.
func TestTheWriterIsFoundBehindAnotherPath(t *testing.T) {
	dir := t.TempDir()
	real, other := filepath.Join(dir, "documents"), filepath.Join(dir, "other")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", other, real).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	if got := openedPath(t, other); got != real {
		t.Logf("the full path is %s", got)
	}
	search := newWriterSearch()
	search.glance()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHoldFilesHelper$")
	cmd.Env = append(os.Environ(), "ONESEC_TEST_HOLD="+real)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	want := map[string]bool{filepath.Join(other, "a.txt"): true, filepath.Join(other, "b.txt"): true}
	run, ok := search.find(t.Context(), other, time.Now(), func(path string) bool { return want[path] })
	if !ok || int(run.PID) != cmd.Process.Pid {
		t.Fatalf("found %v %+v, want process %d", ok, run, cmd.Process.Pid)
	}
}

func openedPath(t *testing.T, path string) string {
	t.Helper()
	return fullPath(path)
}

// TestHoldFilesHelper is no test. It keeps two files of the test above open.
func TestHoldFilesHelper(t *testing.T) {
	dir := os.Getenv("ONESEC_TEST_HOLD")
	if dir == "" {
		t.Skip("only runs as a helper")
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.Write(noise(100_000))
	}
	time.Sleep(20 * time.Second)
}
