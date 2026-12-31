package runtime

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// Clock-controlled events. The tests do not open a socket or read the host.
type scriptedKernel struct {
	read   func() kernelSignal
	closed int
}

func (f *scriptedKernel) next() kernelSignal { return f.read() }
func (f *scriptedKernel) close()             { f.closed++ }

func kernelFixture(t *testing.T) *processSensor {
	t.Helper()
	s, _ := fakeSensor(t, &fakeProcesses{}, 5)
	s.wake = make(chan struct{}, 1)
	s.status.Kernel = &KernelProcessStatus{State: "starting"}
	return s
}

func TestKernelTrailingWake(t *testing.T) {
	for _, signal := range []kernelSignal{execSeen, streamLoss} {
		s := kernelFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		tick := at(10)
		s.now = func() time.Time { return tick }
		i := 0
		f := &scriptedKernel{read: func() kernelSignal {
			i++
			switch i {
			case 1:
				return subscribed
			case 2:
				return execSeen
			case 3:
				if len(s.wake) != 1 {
					t.Fatal("first notification did not wake")
				}
				<-s.wake
				tick = tick.Add(100 * time.Millisecond)
				return signal
			case 4:
				tick = tick.Add(399 * time.Millisecond)
				return idle
			case 5:
				if len(s.wake) != 0 {
					t.Fatal("second poll before throttle expired")
				}
				tick = tick.Add(time.Millisecond)
				return idle
			case 6:
				if len(s.wake) != 1 {
					t.Fatal("lost final notification of a burst")
				}
				<-s.wake
				tick = tick.Add(time.Second)
				return idle
			default:
				cancel()
				return execSeen
			}
		}}
		s.readKernel(ctx, f)
		if f.closed != 1 || len(s.wake) != 0 || s.status.Observed != 0 {
			t.Fatal("extra wake or fabricated inspection")
		}
		k := s.status.Kernel
		if signal == streamLoss && (k.LossSignals != 1 || k.State != "degraded" || k.Execs != 1) {
			t.Fatal(k)
		}
		if signal == execSeen && (k.Execs != 2 || k.LossSignals != 0) {
			t.Fatal(k)
		}
	}
}

// A stream that closes inside the throttle window must not drop the poll that
// its last notification asked for. A close without one must not add a poll.
func TestKernelCloseKeepsHeldWake(t *testing.T) {
	for _, held := range []bool{true, false} {
		s := kernelFixture(t)
		tick := at(10)
		s.now = func() time.Time { return tick }
		i := 0
		f := &scriptedKernel{read: func() kernelSignal {
			i++
			switch i {
			case 1:
				return subscribed
			case 2:
				return execSeen
			case 3:
				<-s.wake
				tick = tick.Add(100 * time.Millisecond)
				if held {
					return execSeen
				}
				return exitSeen
			default:
				if len(s.wake) != 0 {
					t.Fatal("poll requested before the throttle expired")
				}
				return streamClosed
			}
		}}
		if !s.readKernel(t.Context(), f) {
			t.Fatal("a closed stream must be retried")
		}
		if want := map[bool]int{true: 1}[held]; len(s.wake) != want {
			t.Fatalf("held=%t: %d polls requested, want %d", held, len(s.wake), want)
		}
	}
}

type busyConnector struct{}

func (busyConnector) Error() string   { return "temporarily unavailable" }
func (busyConnector) Temporary() bool { return true }

func TestKernelReconnectLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := kernelFixture(t)
		s.now = time.Now
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		first := &syntheticFeed{signals: []kernelSignal{subscribed, execSeen, streamClosed}}
		second := &syntheticFeed{signals: []kernelSignal{subscribed, execSeen, exitSeen}, stop: cancel}
		opens := 0
		s.watchKernel(ctx, func() (kernelFeed, error) {
			opens++
			switch opens {
			case 1:
				return first, nil
			case 2:
				if !first.closed || s.status.Kernel.State != "unavailable" {
					t.Fatal("previous listener still active")
				}
				return nil, busyConnector{}
			case 3:
				if time.Since(start) != 3*time.Second {
					t.Fatal("incorrect backoff")
				}
				if len(s.wake) != 1 {
					t.Fatal("no first wake")
				}
				<-s.wake
				return second, nil
			default:
				t.Fatal("unexpected retry")
				return nil, errors.New("stop")
			}
		})
		k := s.status.Kernel
		if !second.closed || opens != 3 || k.LossSignals != 1 || k.State != "degraded" || k.Reason != "incomplete_stream" || k.Execs != 2 || k.Exits != 1 || len(s.wake) != 1 {
			t.Fatal(k, opens)
		}
	})
}

func TestKernelBackoffAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := kernelFixture(t)
		s.now = time.Now
		ctx, stop := context.WithCancel(t.Context())
		attempts := 0
		prev := time.Now()
		s.watchKernel(ctx, func() (kernelFeed, error) {
			elapsed := time.Since(prev)
			if attempts > 0 && elapsed != min(time.Second<<(attempts-1), time.Minute) {
				t.Fatal(attempts, elapsed)
			}
			prev = time.Now()
			attempts++
			if attempts == 10 {
				stop()
			}
			return nil, busyConnector{}
		})
		if attempts != 10 || time.Since(prev) != 0 {
			t.Fatal("shutdown waited for timer")
		}
		s.watchKernel(t.Context(), func() (kernelFeed, error) {
			attempts++
			if attempts > 11 {
				t.Fatal("permanent error retried")
			}
			return nil, errors.New("unsupported")
		})
		if attempts != 11 || s.status.Kernel.State != "unavailable" {
			t.Fatal("missing failure state")
		}
	})
}

func TestKernelRetryAfterAckTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := kernelFixture(t)
		s.now = time.Now
		ctx, stop := context.WithCancel(t.Context())
		a := &scriptedKernel{read: func() kernelSignal { time.Sleep(time.Second); return idle }}
		b := &syntheticFeed{signals: []kernelSignal{subscribed}, stop: stop}
		started := time.Now()
		opens := 0
		s.watchKernel(ctx, func() (kernelFeed, error) {
			opens++
			if opens == 1 {
				return a, nil
			}
			if opens != 2 || a.closed != 1 || time.Since(started) != 4*time.Second || s.status.Kernel.Reason != "no_ack" {
				t.Fatal(opens, a.closed)
			}
			return b, nil
		})
		if !b.closed || s.status.Kernel.LossSignals != 1 || len(s.wake) != 1 || s.status.Observed != 0 {
			t.Fatal(s.status)
		}
	})
}

func TestKernelRecoveryKeepsPolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &fakeProcesses{}
		s, events := fakeSensor(t, src, 5)
		s.now = time.Now
		s.wake = make(chan struct{}, 1)
		s.status.Kernel = &KernelProcessStatus{State: "starting"}
		src.entries = []processEntry{{pid: 17, started: time.Now(), name: "report-viewer"}}
		ctx, stop := context.WithCancel(t.Context())
		tries := 0
		go s.watchKernel(ctx, func() (kernelFeed, error) { tries++; return nil, busyConnector{} })
		go s.pollLoop(ctx)
		time.Sleep(2500 * time.Millisecond)
		stop()
		synctest.Wait()
		k := s.status.Kernel
		if tries != 2 || k.State != "unavailable" || k.ExtraPolls != 0 || len(*events) != 1 || !(*events)[0].ObservationOnly {
			t.Fatalf("attempts=%d events=%d status=%+v", tries, len(*events), k)
		}
	})
}

func TestKernelExplicitRejectionStopsRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := kernelFixture(t)
		s.now = time.Now
		attempts := 0
		feed := &scriptedKernel{read: func() kernelSignal { return subscriptionRejected }}
		s.watchKernel(t.Context(), func() (kernelFeed, error) {
			attempts++
			if attempts > 1 {
				t.Fatal("retried rejected subscription")
			}
			return feed, nil
		})
		if attempts != 1 || feed.closed != 1 || len(s.wake) != 0 || s.status.Kernel.State != "unavailable" {
			t.Fatal(s.status)
		}
	})
}
