package core

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

type RustSidecarState string

const (
	RustSidecarDisabled    RustSidecarState = "disabled"
	RustSidecarStopped     RustSidecarState = "stopped"
	RustSidecarUnavailable RustSidecarState = "unavailable"
	RustSidecarStarting    RustSidecarState = "starting"
	RustSidecarRunning     RustSidecarState = "running"
	RustSidecarBackoff     RustSidecarState = "restart_backoff"
	RustSidecarExhausted   RustSidecarState = "restart_exhausted"
	RustSidecarDraining    RustSidecarState = "draining"
)

type RustShutdownOutcome string

const (
	RustShutdownGraceful RustShutdownOutcome = "graceful"
	RustShutdownForced   RustShutdownOutcome = "forced"
	RustShutdownUnclean  RustShutdownOutcome = "unclean"
)

// RustSidecarStatus describes the owned process, not its scanner or broker.
type RustSidecarStatus struct {
	State          RustSidecarState    `json:"state"`
	Reason         string              `json:"reason,omitempty"`
	ProcessRunning bool                `json:"process_running"`
	Restarts       int                 `json:"restarts"`
	Shutdown       RustShutdownOutcome `json:"shutdown,omitempty"`
}

type rustSidecarRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// RustSidecar supervises one optional scanner. Only the supervisor launches or
// stops a child; only its Wait goroutine reaps it. API readers see snapshots.
type RustSidecar struct {
	token  string
	cfg    *RustEngineConfig
	busCfg *BusConfig
	logger zerolog.Logger

	mu     sync.Mutex
	run    *rustSidecarRun
	status RustSidecarStatus

	command        func(string, ...string) *exec.Cmd
	gracePeriod    time.Duration
	reapPeriod     time.Duration
	maxRestarts    int
	stableFor      time.Duration
	restartBackoff func(int) time.Duration
}

// NewRustSidecar creates a new Rust sidecar manager.
func NewRustSidecar(cfg *RustEngineConfig, busCfg *BusConfig, logger zerolog.Logger) *RustSidecar {
	state := RustSidecarStopped
	if !cfg.Enabled {
		state = RustSidecarDisabled
	}
	return &RustSidecar{
		cfg: cfg, busCfg: busCfg,
		logger:  logger.With().Str("component", "rust_sidecar").Logger(),
		status:  RustSidecarStatus{State: state},
		command: exec.Command, gracePeriod: 5 * time.Second, reapPeriod: 2 * time.Second,
		maxRestarts: 10, stableFor: time.Minute, restartBackoff: rustRestartDelay,
	}
}

// Start requests a supervised launch. Unavailability of this optional component
// must not stop the Go engine.
func (rs *RustSidecar) Start(parent context.Context, configPath string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if !rs.cfg.Enabled || rs.run != nil {
		return nil
	}
	if err := parent.Err(); err != nil {
		return err
	}
	binary, err := rs.findBinary()
	if err != nil {
		rs.status = RustSidecarStatus{State: RustSidecarUnavailable, Reason: "binary_missing"}
		rs.logger.Warn().Err(err).Msg("rust scanner binary unavailable; Go remains active")
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	run := &rustSidecarRun{cancel: cancel, done: make(chan struct{})}
	rs.run = run
	rs.status = RustSidecarStatus{State: RustSidecarStarting}
	go rs.supervise(ctx, run, binary, rs.buildArgs(configPath))
	return nil
}

// Stop requests a cooperative drain and waits within the process shutdown
// budget. On timeout the supervisor keeps sole ownership of the reaping work.
func (rs *RustSidecar) Stop() error {
	rs.mu.Lock()
	run := rs.run
	budget := rs.gracePeriod + rs.reapPeriod
	rs.mu.Unlock()
	if run == nil {
		return nil
	}
	run.cancel()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-run.done:
		return nil
	case <-timer.C:
		return fmt.Errorf("rust scanner did not exit within its shutdown budget")
	}
}

func (rs *RustSidecar) Status() RustSidecarStatus {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.status
}

// Running reports only whether the supervised process is still alive.
func (rs *RustSidecar) Running() bool {
	return rs.Status().ProcessRunning
}

func (rs *RustSidecar) setStatus(status RustSidecarStatus) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.status = status
}

func (rs *RustSidecar) supervise(ctx context.Context, run *rustSidecarRun, binary string, args []string) {
	defer func() {
		run.cancel()
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.run = nil
		close(run.done)
	}()

	restarts := 0
	for {
		if ctx.Err() != nil {
			rs.setStatus(RustSidecarStatus{State: RustSidecarStopped, Restarts: restarts})
			return
		}
		rs.setStatus(RustSidecarStatus{State: RustSidecarStarting, Restarts: restarts})
		// Intentionally not CommandContext: cancellation closes the control
		// pipe first, instead of killing a process with accepted work.
		cmd := rs.command(binary, args...)
		if cmd.Env == nil {
			cmd.Env = os.Environ()
		}
		cmd.Env = append(cmd.Env, "ONESEC_NATS_URL="+rs.natsURL(), "ONESEC_MANAGED_LIFECYCLE=1")
		if rs.token != "" {
			cmd.Env = append(cmd.Env, "ONESEC_NATS_TOKEN="+rs.token)
		}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		control, err := cmd.StdinPipe()
		reason := "start_failed"
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			if control != nil {
				_ = control.Close()
			}
		} else {
			started := time.Now()
			rs.setStatus(RustSidecarStatus{State: RustSidecarRunning, ProcessRunning: true, Restarts: restarts})
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			select {
			case <-ctx.Done():
				rs.drainProcess(cmd, control, exited, restarts)
				return
			case err = <-exited:
				_ = control.Close()
			}
			if ctx.Err() != nil {
				outcome := RustShutdownGraceful
				if err != nil {
					outcome = RustShutdownUnclean
				}
				rs.setStatus(RustSidecarStatus{State: RustSidecarStopped, Restarts: restarts, Shutdown: outcome})
				return
			}

			if time.Since(started) >= rs.stableFor {
				restarts = 0
			}
			reason = "unexpected_exit"
			if err != nil {
				reason = "process_failed"
			}
		}
		if ctx.Err() != nil {
			rs.setStatus(RustSidecarStatus{State: RustSidecarStopped, Restarts: restarts})
			return
		}
		if restarts >= rs.maxRestarts {
			rs.setStatus(RustSidecarStatus{State: RustSidecarExhausted, Reason: reason, Restarts: restarts})
			rs.logger.Error().Err(err).Str("reason", reason).Int("restarts", restarts).Msg("rust scanner exhausted its restart budget")
			return
		}
		restarts++
		rs.setStatus(RustSidecarStatus{State: RustSidecarBackoff, Reason: reason, Restarts: restarts})
		delay := rs.restartBackoff(restarts)
		rs.logger.Warn().Err(err).Str("reason", reason).Int("restart", restarts).Dur("backoff", delay).Msg("rust scanner will restart")
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (rs *RustSidecar) drainProcess(cmd *exec.Cmd, control io.Closer, exited <-chan error, restarts int) {
	rs.setStatus(RustSidecarStatus{State: RustSidecarDraining, ProcessRunning: true, Restarts: restarts})
	// EOF is an owned, portable control signal. Older scanners that do not
	// consume it still stop under the same bounded forced fallback.
	_ = control.Close()
	timer := time.NewTimer(rs.gracePeriod)
	defer timer.Stop()
	var err error
	outcome := RustShutdownGraceful
	select {
	case err = <-exited:
		if err != nil {
			outcome = RustShutdownUnclean
		}
	case <-timer.C:
		outcome = RustShutdownForced
		rs.logger.Warn().Msg("rust scanner drain deadline elapsed; forcing stop")
		_ = cmd.Process.Kill()
		err = <-exited
	}
	rs.setStatus(RustSidecarStatus{State: RustSidecarStopped, Restarts: restarts, Shutdown: outcome})
	rs.logger.Info().Err(err).Str("outcome", string(outcome)).Msg("rust scanner stopped")
}

func rustRestartDelay(count int) time.Duration {
	seconds := min(count, 8)
	backoff := min(time.Duration(seconds*seconds)*time.Second, time.Minute)
	// #nosec G404 -- restart timing is not security-sensitive.
	return backoff + time.Duration(rand.Int63n(int64(backoff/4)+1)) - backoff/8
}

// buildArgs constructs the CLI arguments for the Rust engine binary.
func (rs *RustSidecar) buildArgs(configPath string) []string {
	args := []string{
		"--config", configPath,
		"--log-format", "json",
		"--log-level", "info",
	}

	if rs.cfg.Capture.Enabled {
		args = append(args, "--capture", "--interface", rs.cfg.Capture.Interface)
	}

	return args
}

func (rs *RustSidecar) natsURL() string {
	if rs.busCfg.Embedded {
		return fmt.Sprintf("nats://127.0.0.1:%d", rs.busCfg.Port)
	}
	return rs.busCfg.URL
}

// findBinary locates the Rust engine binary.
func (rs *RustSidecar) findBinary() (string, error) {
	binary := rs.cfg.Binary
	if binary == "" {
		binary = "1sec-engine"
	}

	// If it's an absolute path, check it directly
	if filepath.IsAbs(binary) {
		if _, err := os.Stat(binary); err != nil {
			return "", fmt.Errorf("rust engine binary not found at %s: %w", binary, err)
		}
		return binary, nil
	}

	// Check common locations relative to the main binary
	execPath, _ := os.Executable()
	execDir := filepath.Dir(execPath)

	candidates := []string{
		filepath.Join(execDir, binary),
		filepath.Join(".", binary),
		filepath.Join(".", "rust", "1sec-engine", "target", "release", binary),
	}

	// Add platform-specific extension on Windows
	if runtime.GOOS == "windows" {
		for i, c := range candidates {
			if filepath.Ext(c) == "" {
				candidates[i] = c + ".exe"
			}
		}
	}

	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			abs, _ := filepath.Abs(candidate)
			return abs, nil
		}
	}

	// Fall back to PATH lookup
	path, err := exec.LookPath(binary)
	if err != nil {
		return "", fmt.Errorf("rust engine binary %q not found in PATH or common locations", binary)
	}
	return path, nil
}
