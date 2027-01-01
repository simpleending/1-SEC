package runtime

import (
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/racetest"
)

// Uses the real kernel, so it needs root. It reads files and starts programs.
// Only a build machine also gets a log file and a key folder for the test.
func TestLiveSensitiveFiles(t *testing.T) {
	if os.Getenv("ONESEC_TEST_LIVE_CONNECTOR") == "" {
		t.Skip("needs a Linux host and root")
	}
	w, cp, config := New(), makeCapturingPipeline(), core.DefaultConfig()
	mod := config.Modules[ModuleName]
	mod.Settings = map[string]any{"realtime_enabled": false} // the rest is on by default
	config.Modules[ModuleName] = mod
	disposable := os.Getenv("GITHUB_ACTIONS") == "true"
	log := "/var/log/onesec-live-test.log"
	if disposable {
		if err := os.WriteFile(log, []byte("entry\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(log)
	}
	if err := w.Start(t.Context(), nil, cp.pipeline, config); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	ready := time.Now().Add(5 * time.Second)
	notices := true
	for st := w.ProcessMonitorStatus(); st.Files == nil || st.Files.State != "observed" || st.Kernel.State != "observed"; st = w.ProcessMonitorStatus() {
		if !disposable && st.Kernel.Reason == "no_ack" { // WSL has no start notices, only the file watch
			notices = false
			break
		}
		if time.Now().After(ready) {
			t.Fatalf("%+v %+v", st.Files, st.Kernel)
		}
		time.Sleep(20 * time.Millisecond)
	}
	want := []string{"Password Or Sign-In File Read"}
	run := func(line string) {
		if out, err := exec.Command("sh", "-c", line).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", line, err, out)
		}
	}
	// A program that ends at once can be gone before it is looked at. The status
	// counts those. With the race detector many end unseen, so the workflow
	// measures the ordinary build in a step of its own.
	const reads = 40
	least := reads * 6 / 10
	if racetest.Slow > 1 {
		least = reads / 5
	}
	if n, err := strconv.Atoi(os.Getenv("ONESEC_TEST_LEAST_READS")); err == nil {
		least = n
	}
	for range reads {
		run("cat /etc/shadow > /dev/null")
	}
	if disposable {
		run(": > " + log)
		want = append(want, "Log Emptied")
	}
	if _, err := exec.LookPath("strace"); err == nil && notices {
		run("sleep 2 & timeout 1 strace -p $! 2>/dev/null; true")
		want = append(want, "Program Took Control Of Another One")
	}
	end := time.Now().Add(5 * time.Second)
	for {
		titles := cp.alertTitles()
		seen := 0
		for _, title := range titles {
			if title == want[0] {
				seen++
			}
		}
		files := *w.ProcessMonitorStatus().Files
		seen += int(files.Repeats + files.NotShown) // one command is one alert; the rest is counted
		if (seen >= least || !notices && w.ProcessMonitorStatus().Files.Opens >= reads) && !slices.ContainsFunc(want, func(x string) bool { return !slices.Contains(titles, x) }) {
			for _, title := range want {
				// A program that ends at once is known in full, by name only or not at all.
				if n := len(slices.DeleteFunc(slices.Clone(titles), func(x string) bool { return x != title })); n > 3 || n > 1 && title != want[0] {
					t.Errorf("%q came %d times: %q", title, n, titles)
					cp.mu.Lock()
					for _, a := range cp.alerts {
						t.Log(a.Description)
					}
					cp.mu.Unlock()
				}
			}
			t.Logf("%d of %d reads; %+v; %+v", seen, reads, *w.ProcessMonitorStatus().Files, *w.ProcessMonitorStatus().Kernel)
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d of %d reads, wanted %v, got %s; %+v; %+v", seen, reads, want, strings.Join(titles, "|"), *w.ProcessMonitorStatus().Files, *w.ProcessMonitorStatus().Kernel)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
