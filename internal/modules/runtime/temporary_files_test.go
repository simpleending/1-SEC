package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Every program on Linux writes to /tmp. Only programs and known attack files
// there are worth an alert.
func TestOrdinaryTemporaryFilesAreQuiet(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the real-time watcher and its folders are for Linux")
	}
	dir, err := os.MkdirTemp("/tmp", "onesec-quiet-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	write := func(name string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, c := range []struct {
		path string
		want core.Severity
	}{
		{write("session.json", 0o600), core.SeverityInfo},
		{write("capabilities.json", 0o600), core.SeverityInfo},
		{write("notes.social.txt", 0o600), core.SeverityInfo},
		{"/run/user/1000/bus-lock", core.SeverityInfo},
		{write("setup.py", 0o600), core.SeverityLow},
		{write("a.out", 0o700), core.SeverityMedium},
		{write("run.sh", 0o700), core.SeverityMedium},
		{write("libx.so.1", 0o700), core.SeverityMedium},
		{write("AnsiballZ_sudoers.py", 0o700), core.SeverityMedium},
		{write("test_capability.py", 0o600), core.SeverityLow},
		{write("is_dirty.py", 0o600), core.SeverityLow},
		{write("suid", 0o700), core.SeverityHigh},
		{"/dev/shm/drop.sh", core.SeverityHigh},
		{write("dirtypipe", 0o700), core.SeverityCritical},
		{write("ld.so.preload", 0o600), core.SeverityCritical},
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		w.emitFileChange(FileChange{Path: c.path, Type: "close_write"}, "realtime")
		got := core.SeverityInfo
		for _, a := range cp.alerts {
			got = max(got, a.Severity)
		}
		if got != c.want || (c.want == core.SeverityInfo) != (len(cp.alerts) == 0) {
			t.Errorf("%s: %v with %d alerts, want %v", strings.TrimPrefix(c.path, dir), got, len(cp.alerts), c.want)
		}
		_ = w.Stop()
		// A folder the owner chose reports every change.
		w = startedModuleWithPipeline(t, cp)
		w.chosen = []string{filepath.Dir(c.path)}
		before := len(cp.alerts)
		w.emitFileChange(FileChange{Path: c.path, Type: "close_write"}, "realtime")
		if len(cp.alerts) == before {
			t.Errorf("%s in a chosen folder: no alert", c.path)
		}
		_ = w.Stop()
	}
}

// Linux reports each step of writing a file. One script is one alert, and
// cleaning it up is none.
func TestOneScriptIsOneAlert(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the real-time watcher and its folders are for Linux")
	}
	dir, err := os.MkdirTemp("/tmp", "onesec-once-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer func() { _ = w.Stop() }()
	path := filepath.Join(dir, "job.sh")
	step := func(change string, want int) {
		t.Helper()
		w.emitFileChange(FileChange{Path: path, Type: change}, "realtime")
		if cp.count() != want {
			t.Fatalf("after %s: %d alerts, want %d", change, cp.count(), want)
		}
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	step("created", 1)
	step("modified", 1)
	step("close_write", 1)
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	step("attrib", 2) // it can be started now, which is more serious
	step("attrib", 2)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	step("deleted", 2)
	if err := os.WriteFile(path, []byte("another one"), 0o700); err != nil {
		t.Fatal(err)
	}
	step("created", 3) // a new file under the old name
	step("moved_to", 4)
	step("attrib", 4)
	finding := &runtimeFileFinding{AlertType: "realtime_transient_exec", Severity: core.SeverityHigh}
	if w.alreadyReported(path, finding, time.Now().Add(2*sameFileFor)) {
		t.Error("a change much later was kept quiet")
	}
	if w.alreadyReported(filepath.Join(dir, "other.sh"), finding, time.Now()) {
		t.Error("another file was kept quiet")
	}
}
