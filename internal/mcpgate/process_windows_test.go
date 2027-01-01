package mcpgate

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A server may start helpers at once. They belong to the job only if the server
// was in it before its first step.
func TestServerWaitsForItsJob(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "MCPGATE_SERVER=x", "MCPGATE_LOG="+log)
	prepare(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(log); err == nil {
		t.Error("the server ran before it was in the job")
	}
	release, err := contain(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the server does not go on")
	}
	if _, err := os.Stat(log); err != nil {
		t.Error("the server never ran:", err)
	}
}
