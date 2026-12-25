package core

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// These processes only wait for a local control pipe or exit. They do not
// connect to a broker, scan inputs, or execute any response.
func TestRustSidecarLifecycleHelper(t *testing.T) {
	mode := os.Getenv("ONESEC_TEST_SIDECAR_MODE")
	if mode == "" {
		return
	}
	marker := os.Getenv("ONESEC_TEST_SIDECAR_MARKER")
	if err := os.WriteFile(marker+".started", []byte("started"), 0600); err != nil {
		os.Exit(9)
	}
	switch mode {
	case "cooperate":
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			os.Exit(8)
		}
		if err := os.WriteFile(marker+".drained", []byte("drained"), 0600); err != nil {
			os.Exit(7)
		}
	case "ignore":
		time.Sleep(time.Minute)
	case "exit":
		// A clean but unsolicited child exit is a normal supervisor case.
	default:
		os.Exit(6)
	}
	os.Exit(0)
}

func newLifecycleTestSidecar(t *testing.T, mode string) (*RustSidecar, string, *atomic.Int32) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "child")
	starts := &atomic.Int32{}
	sidecar := NewRustSidecar(&RustEngineConfig{Enabled: true, Binary: binary}, &BusConfig{}, zerolog.Nop())
	sidecar.command = func(path string, _ ...string) *exec.Cmd {
		starts.Add(1)
		cmd := exec.Command(path, "-test.run=^TestRustSidecarLifecycleHelper$")
		cmd.Env = append(os.Environ(), "ONESEC_TEST_SIDECAR_MODE="+mode, "ONESEC_TEST_SIDECAR_MARKER="+marker, "GORACE=atexit_sleep_ms=0")
		return cmd
	}
	// Exercise the actual supervisor grace period for a cooperative process.
	// The unresponsive fixture overrides it to exercise the forced path.
	sidecar.reapPeriod = 2 * time.Second
	sidecar.restartBackoff = func(int) time.Duration { return 2 * time.Millisecond }
	t.Cleanup(func() { _ = sidecar.Stop() })
	return sidecar, marker, starts
}

func waitForSidecar(t *testing.T, condition func() bool) {
	t.Helper()
	// Starting a child program can take many seconds on a busy computer.
	deadline := time.Now().Add(30 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("sidecar lifecycle condition was not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func sidecarMarker(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestRustSidecarCooperativeStopHasSingleOwner(t *testing.T) {
	sidecar, marker, starts := newLifecycleTestSidecar(t, "cooperate")
	if err := sidecar.Start(context.Background(), "fixture"); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return sidecar.Running() && sidecarMarker(marker+".started") })
	if err := sidecar.Start(context.Background(), "fixture"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Go(func() {
			if err := sidecar.Stop(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got := sidecar.Status()
	if got.ProcessRunning || got.State != RustSidecarStopped || got.Shutdown != RustShutdownGraceful ||
		starts.Load() != 1 || !sidecarMarker(marker+".drained") {
		t.Fatalf("expected a single cooperatively drained child, got starts=%d status=%+v", starts.Load(), got)
	}
}

func TestRustSidecarForceStopsUnresponsiveChild(t *testing.T) {
	sidecar, marker, _ := newLifecycleTestSidecar(t, "ignore")
	sidecar.gracePeriod = 25 * time.Millisecond
	if err := sidecar.Start(context.Background(), "fixture"); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return sidecarMarker(marker + ".started") })
	if err := sidecar.Stop(); err != nil {
		t.Fatal(err)
	}
	got := sidecar.Status()
	if got.ProcessRunning || got.Shutdown != RustShutdownForced || got.State != RustSidecarStopped {
		t.Fatalf("a forced stop must not report graceful completion: %+v", got)
	}
}

func TestRustSidecarUnexpectedExitIsRetriedWithFiniteBudget(t *testing.T) {
	sidecar, _, starts := newLifecycleTestSidecar(t, "exit")
	sidecar.maxRestarts = 2
	if err := sidecar.Start(context.Background(), "fixture"); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return sidecar.Status().State == RustSidecarExhausted })
	got := sidecar.Status()
	if got.ProcessRunning || starts.Load() != 3 || got.Restarts != 2 {
		t.Fatalf("expected initial attempt and two restarts, got starts=%d status=%+v", starts.Load(), got)
	}
}

func TestRustSidecarParentCancellationStillDrains(t *testing.T) {
	sidecar, marker, _ := newLifecycleTestSidecar(t, "cooperate")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sidecar.Start(ctx, "fixture"); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool { return sidecarMarker(marker + ".started") })
	cancel()
	if err := sidecar.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := sidecar.Status(); got.Shutdown != RustShutdownGraceful || !sidecarMarker(marker+".drained") {
		t.Fatalf("parent cancellation must request drain, not hard kill: %+v", got)
	}
}

func TestRustSidecarMissingBinaryKeepsGoAvailable(t *testing.T) {
	sidecar := NewRustSidecar(&RustEngineConfig{Enabled: true, Binary: filepath.Join(t.TempDir(), "missing")}, &BusConfig{}, zerolog.Nop())
	if err := sidecar.Start(context.Background(), "fixture"); err != nil {
		t.Fatal(err)
	}
	if got := sidecar.Status(); got.State != RustSidecarUnavailable || got.ProcessRunning {
		t.Fatalf("missing optional sidecar must remain explicitly unavailable: %+v", got)
	}
}
