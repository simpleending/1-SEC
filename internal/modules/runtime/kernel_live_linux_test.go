package runtime

import (
	"context"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// cutFeed closes its own descriptor on request, so the next read reports the
// same condition as a listener that the system closed.
type cutFeed struct {
	*connectorFeed
	cut  atomic.Bool
	done bool
}

func (f *cutFeed) next() kernelSignal {
	if f.cut.Load() && !f.done {
		f.done = true
		_ = unix.Close(f.fd)
		f.fd = 1 << 20 // never a live descriptor here, so nothing else can be read or closed
	}
	return f.connectorFeed.next()
}

// Needs a native Linux host in the initial namespaces, and usually root.
// It opens real sockets and starts /bin/sleep. It stops nothing else.
func TestLiveConnectorReconnect(t *testing.T) {
	if os.Getenv("ONESEC_TEST_LIVE_CONNECTOR") != "1" {
		t.Skip("set ONESEC_TEST_LIVE_CONNECTOR=1 on a native Linux host")
	}
	src, err := newProcessSource()
	if err != nil {
		t.Fatal(err)
	}
	// Ordinary polling is an hour away, so only a notification can find the process.
	s := newProcessSensor(src, processSettings{interval: time.Hour, perMin: 600}, "h")
	if err := s.baseline(); err != nil {
		t.Fatal(err)
	}
	s.status.Kernel = &KernelProcessStatus{State: "starting"}
	s.wake = make(chan struct{}, 1)
	s.caught = make(chan caughtStart, 64)
	ctx, stop := context.WithCancel(t.Context())
	feeds := make(chan *cutFeed, 8)
	watched, polled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		s.watchKernel(ctx, func() (kernelFeed, error) {
			f, err := openKernelFeed()
			if err != nil {
				return nil, err
			}
			c := &cutFeed{connectorFeed: f.(*connectorFeed)}
			feeds <- c
			return c, nil
		})
	}()
	go func() { defer close(polled); s.pollLoop(ctx) }()
	defer func() { stop(); <-watched; <-polled }()

	status := func() (ProcessMonitorStatus, KernelProcessStatus) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.status, *s.status.Kernel
	}
	await := func(what string, ok func(ProcessMonitorStatus, KernelProcessStatus) bool) {
		t.Helper()
		end := time.Now().Add(10 * time.Second)
		for time.Now().Before(end) {
			if st, k := status(); ok(st, k) {
				t.Logf("%s: %+v", what, k)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_, k := status()
		t.Fatalf("%s: not seen, last state %+v", what, k)
	}
	probe := func(what string) {
		t.Helper()
		before, kernel := status()
		c := exec.Command("/bin/sleep", "20")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
		await(what, func(st ProcessMonitorStatus, k KernelProcessStatus) bool {
			return k.Execs > kernel.Execs && k.Inspected > kernel.Inspected && st.Observed > before.Observed
		})
	}

	await("acknowledged", func(_ ProcessMonitorStatus, k KernelProcessStatus) bool { return k.State == "observed" })
	probe("first listener")
	_, kernel := status()
	for range 50 {
		if err := exec.Command("/bin/true", "short").Run(); err != nil {
			t.Fatal(err)
		}
	}
	await("short programs", func(_ ProcessMonitorStatus, k KernelProcessStatus) bool { return k.Inspected >= kernel.Inspected+40 })
	(<-feeds).cut.Store(true)
	await("closed", func(_ ProcessMonitorStatus, k KernelProcessStatus) bool { return k.Reason == "connector_closed" })
	await("reconnected with the gap visible", func(_ ProcessMonitorStatus, k KernelProcessStatus) bool {
		return k.State == "degraded" && k.Reason == "incomplete_stream" && k.LossSignals > 0
	})
	probe("second listener")
}
