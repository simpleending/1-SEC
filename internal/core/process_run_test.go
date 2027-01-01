package core

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSleepingChild(t *testing.T) {
	if os.Getenv("ONESEC_TEST_CHILD") == "" {
		t.Skip("started by the tests below")
	}
	time.Sleep(time.Minute)
}

// sleeper starts a harmless program of this test and returns how to see it end.
func sleeper(t *testing.T) (ProcessRun, chan error) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("stopping one exact program is not available here")
	}
	// A copy, because the engine never stops its own program file.
	data, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "sleeper.exe")
	if err := os.WriteFile(program, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-test.run=^TestSleepingChild$")
	cmd.Env = append(os.Environ(), "ONESEC_TEST_CHILD=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		time.Sleep(50 * time.Millisecond) // Windows frees the file a moment later
	})
	run, err := FindProcess(uint32(cmd.Process.Pid))
	for try := 0; try < 50 && (err != nil || run.Path == ""); try++ {
		time.Sleep(20 * time.Millisecond)
		run, err = FindProcess(uint32(cmd.Process.Pid))
	}
	if err != nil || run.Start == 0 || run.Path == "" {
		t.Fatalf("%+v %v", run, err)
	}
	return run, ended
}

func alive(t *testing.T, ended chan error) {
	t.Helper()
	select {
	case <-ended:
		t.Fatal("the program was stopped")
	case <-time.After(100 * time.Millisecond):
	}
}

func gone(t *testing.T, ended chan error) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the program still runs")
	}
}

func TestOnlyTheSameRunIsStopped(t *testing.T) {
	run, ended := sleeper(t)
	later := run
	later.Start++
	if err := stopRun(later); !errors.Is(err, errProcessChanged) {
		t.Fatalf("another start time: %v", err)
	}
	other := run
	other.Path += "x"
	if err := stopRun(other); !errors.Is(err, errProcessChanged) {
		t.Fatalf("another program file: %v", err)
	}
	alive(t, ended)
	if err := stopRun(run); err != nil {
		t.Fatal(err)
	}
	gone(t, ended)
	if err := stopRun(run); !errors.Is(err, errProcessGone) {
		t.Fatalf("stopped twice: %v", err)
	}
}

func TestNamedProgramsAreStoppedOnlyByChoice(t *testing.T) {
	for _, c := range []struct {
		what           string
		mayStop, dry   bool
		approval       bool
		copied         bool
		status         ActionStatus
		ends, approves bool
	}{
		{what: "not chosen"},
		{what: "dry run", mayStop: true, dry: true, status: ActionStatusDryRun},
		{what: "chosen", mayStop: true, status: ActionStatusSuccess, ends: true},
		{what: "waits for a person", mayStop: true, approval: true, status: ActionStatusSkipped},
		{what: "approved by a person", mayStop: true, approval: true, approves: true, status: ActionStatusSuccess, ends: true},
		{what: "only a copy of the alert", copied: true},
	} {
		t.Run(c.what, func(t *testing.T) {
			run, ended := sleeper(t)
			cfg := enforcementConfig("safe", c.dry)
			if c.approval {
				cfg.Enforcement.ApprovalGate = DefaultApprovalGateConfig()
				cfg.Enforcement.ApprovalGate.Enabled = true
			}
			re := testResponseEngine(t, cfg)
			defer re.Stop()
			alert := NewAlert(NewSecurityEvent("ransomware", "mass_encryption", SeverityCritical, "test"), "t", "d")
			alert.NameProcess(run, c.mayStop)
			if c.copied {
				alert.process = nil
			}
			re.handleAlert(alert)
			if c.approves {
				for _, pa := range re.ApprovalGate.GetPending() {
					if _, err := re.ApprovalGate.Approve(pa.ID, "ana"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c.ends {
				gone(t, ended)
			} else {
				alive(t, ended)
			}
			var got ActionStatus
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				got = ""
				for _, r := range re.GetRecords(100, "ransomware") {
					if r.Action == ActionKillProcess && (got == "" || r.Status == c.status) {
						got = r.Status
					}
				}
				if got == c.status {
					break
				}
			}
			if got != c.status {
				t.Fatalf("record says %q, want %q", got, c.status)
			}
		})
	}
}

func TestSystemProgramsAreNeverStopped(t *testing.T) {
	for _, c := range []struct {
		goos, path string
		refused    bool
	}{
		{"linux", "/usr/lib/systemd/systemd-journald", true},
		{"linux", "/usr/sbin/sshd", true},
		{"linux", "/usr/sbin/smbd", true},
		{"linux", "/usr/bin/dockerd", true},
		{"windows", `C:\Windows\System32\svchost.exe`, true},
		{"windows", `C:\WINDOWS\explorer.exe`, true},
		{"windows", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`, true},
		{"linux", "", true},
		{"linux", "/tmp/sshd", false},
		{"linux", "/home/a/systemd", false},
		{"linux", "/usr/local/bin/sshd", false},
		{"linux", "/usr/bin/python3.12", false},
		{"linux", "/tmp/x (deleted)", false},
		{"windows", `C:\Users\a\AppData\svchost.exe`, false},
		{"windows", `C:\Windows\Temp\svchost.exe`, false},
		{"windows", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, false},
	} {
		err := protectedRun(ProcessRun{PID: 999999, Start: 5, Path: c.path}, c.goos)
		if (err != nil) != c.refused {
			t.Errorf("%s: %v", c.path, err)
		}
	}
	own, err := FindProcess(uint32(os.Getpid()))
	if runtime.GOOS != "darwin" && (err != nil || stopRun(own) == nil) {
		t.Fatalf("this engine could be stopped: %v", err)
	}
	if protectedRun(ProcessRun{PID: 1, Start: 1, Path: "/x"}, "linux") == nil {
		t.Fatal("the first process could be stopped")
	}
}
