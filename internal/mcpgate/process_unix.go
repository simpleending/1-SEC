//go:build !windows

package mcpgate

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// The server gets a process group of its own, so its helpers end with it.
func prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// contain ends helpers that the server left behind, as the job does on Windows.
func contain(cmd *exec.Cmd) (release func(), err error) { return func() { kill(cmd) }, nil }

func ask(cmd *exec.Cmd) { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }

func kill(cmd *exec.Cmd) { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

func stopSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} }

// keepPipe turns a client that is gone into an error of the write. Without it,
// the signal would end the gateway before it can end the server.
func keepPipe() (release func()) {
	c := make(chan os.Signal, 1) // never read
	signal.Notify(c, syscall.SIGPIPE)
	return func() { signal.Stop(c) }
}

func exitCode(state *os.ProcessState) int {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}
