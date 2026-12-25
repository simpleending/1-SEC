package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
		{write("setup.py", 0o600), core.SeverityMedium},
		{write("a.out", 0o700), core.SeverityMedium},
		{write("run.sh", 0o700), core.SeverityHigh},
		{write("libx.so.1", 0o700), core.SeverityHigh},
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
		// A folder the owner chose reports every change.
		w.chosen = []string{filepath.Dir(c.path)}
		before := len(cp.alerts)
		w.emitFileChange(FileChange{Path: c.path, Type: "close_write"}, "realtime")
		if len(cp.alerts) == before {
			t.Errorf("%s in a chosen folder: no alert", c.path)
		}
		_ = w.Stop()
	}
}
