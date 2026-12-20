package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
)

func TestPortableRustScannerCooperatesWithManagedStop(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { exercisePortableRustScanner(t, false) })
	t.Run("requested_capture_unavailable", func(t *testing.T) { exercisePortableRustScanner(t, true) })
}

func exercisePortableRustScanner(t *testing.T, captureRequested bool) {
	binary := os.Getenv("ONESEC_TEST_PORTABLE_RUST_BINARY")
	if binary == "" {
		t.Skip("set ONESEC_TEST_PORTABLE_RUST_BINARY to the exact portable scanner build")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("the portable scanner test requires an absolute path")
	}

	bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	scanner := NewRustSidecar(&RustEngineConfig{Enabled: true, Binary: binary,
		Capture: RustCaptureConfig{Enabled: captureRequested, Interface: "portable-fixture"}},
		&BusConfig{URL: bus.ns.ClientURL()}, zerolog.Nop())
	scanner.token = bus.token
	t.Cleanup(func() { _ = scanner.Stop() })
	cfg := filepath.Join(t.TempDir(), "scanner.yaml")
	if err := os.WriteFile(cfg, []byte("rust_engine:\n  workers: 1\n  buffer_size: 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := scanner.Start(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool {
		_, err := bus.js.ConsumerInfo("SECURITY_EVENTS", "rust-engine")
		return err == nil && scanner.Running()
	})
	event := NewSecurityEvent("fixture", "status_note", SeverityInfo, "ordinary workspace is ready")
	event.Details["observation"] = "all checks complete"
	if err := bus.PublishEvent(event); err != nil {
		t.Fatal(err)
	}
	waitForSidecar(t, func() bool {
		consumer, err := bus.js.ConsumerInfo("SECURITY_EVENTS", "rust-engine")
		return err == nil && consumer.AckFloor.Stream == 1
	})

	if err := scanner.Stop(); err != nil {
		t.Fatal(err)
	}
	if status := scanner.Status(); status.State != RustSidecarStopped || status.ProcessRunning ||
		status.Shutdown != RustShutdownGraceful {
		t.Fatalf("portable scanner did not finish its managed drain: %+v", status)
	}
	results, err := bus.js.StreamInfo("SECURITY_MATCH_RESULTS")
	if err != nil || results.State.Msgs != 0 {
		t.Fatalf("ordinary fixture should not generate a match: stream=%+v err=%v", results, err)
	}
}
