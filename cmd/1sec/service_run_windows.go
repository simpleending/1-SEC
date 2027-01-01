package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// runAsWindowsService runs "1sec up" under the service manager of Windows and
// returns true, or returns false when a person started it.
func runAsWindowsService(args []string) bool {
	if service, err := svc.IsWindowsService(); err != nil || !service {
		return false
	}
	_ = os.Setenv("ONESEC_SERVICE", "1")
	if log, err := eventlog.Open(windowsEventSource); err == nil {
		lines := &problemLines{}
		systemLog = func(line string) {
			if text, serious, ok := lines.pick(line, time.Now()); ok {
				if serious {
					_ = log.Error(1, text)
				} else {
					_ = log.Warning(1, text)
				}
			}
		}
		_ = log.Info(1, "1-SEC "+version+" starts.")
		defer func() { _ = log.Info(1, "1-SEC stopped.") }()
	}
	if err := svc.Run(windowsServiceName, windowsEngine{args}); err != nil {
		fmt.Fprintln(os.Stderr, "running as a Windows service:", err)
		beforeExit()
		os.Exit(1)
	}
	return true
}

type windowsEngine struct{ args []string }

// Execute reports to Windows while the engine starts, runs and stops. An error
// of the engine ends the program, which Windows counts as a crash and restarts.
func (e windowsEngine) Execute(_ []string, requests <-chan svc.ChangeRequest, report chan<- svc.Status) (bool, uint32) {
	report <- svc.Status{State: svc.StartPending, WaitHint: 120_000}
	for i, word := range e.args { // relative paths in the settings start there, not in System32
		if word == "--config" && i+1 < len(e.args) {
			_ = os.Chdir(filepath.Dir(e.args[i+1]))
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		runUp(ctx, e.args, func() { close(ready) })
	}()
	now := svc.Status{State: svc.StartPending, WaitHint: 120_000}
	for {
		select {
		case <-ready:
			ready = nil
			now = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			report <- now
		case <-done:
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				report <- now
			case svc.Stop, svc.Shutdown:
				now = svc.Status{State: svc.StopPending, WaitHint: 60_000}
				report <- now
				stop()
			}
		}
	}
}
