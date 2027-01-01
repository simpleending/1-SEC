package runtime

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestKernelDatagrams(t *testing.T) {
	bo := binary.NativeEndian
	const port = 73
	for _, on := range []bool{true, false} {
		req := processSubscription(port, on)
		op := uint32(2)
		if on {
			op = 1
		}
		if bo.Uint32(req[:]) != 40 || bo.Uint16(req[4:]) != 3 || bo.Uint32(req[12:]) != port || bo.Uint32(req[16:]) != 1 || bo.Uint32(req[20:]) != 1 || bo.Uint32(req[28:]) != port || bo.Uint16(req[32:]) != 4 || bo.Uint32(req[36:]) != op {
			t.Fatal("invalid request")
		}
	}
	b := make([]byte, 76)
	bo.PutUint32(b, 76)
	bo.PutUint16(b[4:], 3)
	bo.PutUint32(b[16:], 1)
	bo.PutUint32(b[20:], 1)
	bo.PutUint16(b[32:], 40)
	if processNotification(b, 0, port) != idle {
		t.Fatal("foreign ack")
	}
	bo.PutUint32(b[28:], port+1)
	if processNotification(b, 0, port) != subscribed {
		t.Fatal("ack")
	}
	bo.PutUint32(b[52:], 1)
	if processNotification(b, 0, port) != subscriptionRejected {
		t.Fatal("error ack")
	}
	bo.PutUint32(b[28:], 0)
	for k, want := range map[uint32]kernelSignal{1: forkSeen, 2: execSeen, 0x80000000: exitSeen, 4: idle} {
		bo.PutUint32(b[36:], k)
		if processNotification(b, 0, port) != want || processNotification(b, 123, port) != idle {
			t.Fatal("event or sender", k)
		}
	}
	for n := 0; n < len(b); n++ {
		if processNotification(b[:n], 0, port) != streamLoss {
			t.Fatal("short", n)
		}
	}
	for _, off := range []int{0, 4, 12, 16, 20, 32} {
		b[off] ^= 8
		if processNotification(b, 0, port) != streamLoss {
			t.Fatal("header", off)
		}
		b[off] ^= 8
	}
}

type syntheticFeed struct {
	signals []kernelSignal
	stop    context.CancelFunc
	closed  bool
}

func (f *syntheticFeed) next() kernelSignal {
	if len(f.signals) == 0 {
		f.stop()
		return idle
	}
	v := f.signals[0]
	f.signals = f.signals[1:]
	return v
}
func (f *syntheticFeed) close() { f.closed = true }
func TestKernelSensorCoverage(t *testing.T) {
	for _, settings := range []map[string]any{{"kernel_process_events": 1}, {"sensitive_file_watch": 1}, {"kernel_call_watch": 1}, {"process_monitor": true, "sensitive_file_watch": false, "kernel_call_watch": true}, {"process_monitor": false, "autostart_watch": false, "sensitive_file_watch": true}, {"process_monitor": false, "autostart_watch": false, "kernel_process_events": true}} {
		if _, err := parseProcessSettings(settings); err == nil {
			t.Fatal("bad config")
		}
	}
	if cfg, err := parseProcessSettings(map[string]any{"process_monitor": true, "kernel_process_events": true}); err != nil || !cfg.kernel {
		t.Fatal(err)
	}
	for _, which := range []string{"unavailable", "timeout", "closed", "loss", "burst"} {
		t.Run(which, func(t *testing.T) {
			s, events := fakeSensor(t, &fakeProcesses{}, 10)
			s.wake = make(chan struct{}, 1)
			s.status.Kernel = &KernelProcessStatus{State: "starting"}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			feed := &syntheticFeed{stop: stop, signals: []kernelSignal{execSeen, subscribed, forkSeen, execSeen, exitSeen}}
			switch which {
			case "unavailable":
				s.kernelFailure("connector_unavailable")
			case "closed":
				feed.signals = []kernelSignal{subscribed, streamClosed}
			case "timeout":
				feed.signals = []kernelSignal{idle, idle}
				n := 0
				s.now = func() time.Time { n += 2; return at(n) }
			case "loss":
				feed.signals = append(feed.signals, streamLoss, execSeen, subscribed)
			case "burst":
				for range 1000 {
					feed.signals = append(feed.signals, execSeen)
				}
			}
			if which != "unavailable" {
				s.readKernel(ctx, feed)
				if !feed.closed {
					t.Fatal("reader leaked")
				}
			}
			w := &Watcher{processes: s}
			got := w.ProcessMonitorStatus()
			k := got.Kernel
			if k.State != "observed" && got.State != "degraded" {
				t.Fatal("incomplete coverage was hidden")
			}
			if len(*events) != 0 || got.Observed != 0 {
				t.Fatal("notification treated as inspected")
			}
			switch which {
			case "loss":
				if k.State != "degraded" || k.LossSignals != 1 || k.Execs != 2 {
					t.Fatal(k)
				}
			case "burst":
				if k.State != "observed" || k.Execs != 1001 || k.Forks != 1 || k.Exits != 1 || len(s.wake) != 1 {
					t.Fatal(k)
				}
			default:
				if k.State != "unavailable" || k.Reason == "" || len(s.wake) != 0 {
					t.Fatal(k)
				}
			}
			k.State = "changed"
			if w.ProcessMonitorStatus().Kernel.State == "changed" {
				t.Fatal("status aliases internal state")
			}
		})
	}
}

func TestKernelWakeRunsBoundedPoll(t *testing.T) {
	source := &fakeProcesses{details: map[uint32]processDetail{}}
	s, events := fakeSensor(t, source, 1)
	s.interval = time.Hour
	s.wake = make(chan struct{}, 1)
	s.status.Kernel = &KernelProcessStatus{State: "starting"}
	source.entries = []processEntry{{10, 1, at(5), "notes"}, {11, 1, at(6), "planner"}}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s.readKernel(ctx, &syntheticFeed{signals: []kernelSignal{subscribed, execSeen, execSeen}, stop: stop})
	ctx, done := context.WithTimeout(t.Context(), 2*time.Second)
	defer done()
	old := s.emit
	s.emit = func(a, b *core.SecurityEvent) { old(a, b); done() }
	s.pollLoop(ctx)
	if s.status.Kernel.ExtraPolls != 1 || len(*events) != 1 || s.status.Dropped != 1 || s.status.Kernel.Execs != 2 {
		t.Fatal("extra poll did not share the existing limit", s.status)
	}
}
