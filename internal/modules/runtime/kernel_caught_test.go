package runtime

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// brieflySource holds programs that are gone before the table is read again.
type brieflySource struct {
	live map[uint32]processEntry
	line map[uint32]string
}

func (b *brieflySource) snapshot(int) (processSnapshot, error) {
	return processSnapshot{entries: []processEntry{b.live[1]}}, nil
}
func (b *brieflySource) detail(e processEntry) processDetail {
	return processDetail{commandLine: b.line[e.pid]}
}
func (b *brieflySource) entry(pid uint32) (processEntry, bool, error) {
	if e, ok := b.live[pid]; ok {
		return e, false, nil
	}
	return processEntry{}, false, errors.New("gone")
}

type startsFeed struct {
	signals []kernelSignal
	pids    []uint32
	pid     uint32
	stop    context.CancelFunc
}

func (f *startsFeed) next() kernelSignal {
	if len(f.signals) == 0 {
		f.stop()
		return idle
	}
	signal := f.signals[0]
	f.signals, f.pid, f.pids = f.signals[1:], f.pids[0], f.pids[1:]
	return signal
}
func (f *startsFeed) started() uint32 { return f.pid }
func (f *startsFeed) close()          {}

func TestShortProgramsAreReadWhenTheyStart(t *testing.T) {
	at := time.Now().Add(-time.Minute)
	source := &brieflySource{
		live: map[uint32]processEntry{
			1: {pid: 1, started: at, name: "init"}, 7: {pid: 7, ppid: 1, started: at, name: "bash"},
			8: {pid: 8, ppid: 7, started: at.Add(time.Second), name: "cat"}, 9: {pid: 9, ppid: 7, started: at.Add(2 * time.Second), name: "late"},
		},
		line: map[uint32]string{8: "cat /etc/shadow"},
	}
	s := newProcessSensor(source, processSettings{interval: time.Hour, perMin: 2}, "h")
	var events []*core.SecurityEvent
	s.emit = func(local, shared *core.SecurityEvent) {
		if _, found := shared.Details["command_line"]; found {
			t.Error("the stored copy holds a command line")
		}
		events = append(events, local)
	}
	if err := s.baseline(); err != nil {
		t.Fatal(err)
	}
	s.status.Kernel = &KernelProcessStatus{}
	s.wake, s.caught = make(chan struct{}, 1), make(chan caughtStart, 8)
	ctx, stop := context.WithCancel(t.Context())
	s.readKernel(ctx, &startsFeed{stop: stop, signals: []kernelSignal{subscribed, execSeen}, pids: []uint32{0, 8}})
	if len(s.caught) != 1 || len(s.wake) != 0 {
		t.Fatalf("caught %d, extra looks %d", len(s.caught), len(s.wake))
	}
	// Its successor in the same process counts as a start of its own.
	c := <-s.caught
	s.inspect(c)
	c.entry.name, c.detail.commandLine = "id", "id"
	s.inspect(c)
	s.inspect(c) // over the limit of two a minute
	if len(events) != 2 || s.status.Dropped != 1 || s.status.Kernel.Inspected != 2 {
		t.Fatalf("%d events, %+v", len(events), s.status)
	}
	if d := events[0].Details; d["command_line"] != "cat /etc/shadow" || d["parent_process"] != "bash" || !events[0].ObservationOnly {
		t.Fatalf("%+v", d)
	}
	// A program that already ended asks for a look at the table instead.
	ctx, stop = context.WithCancel(t.Context())
	s.readKernel(ctx, &startsFeed{stop: stop, signals: []kernelSignal{subscribed, execSeen, execSeen}, pids: []uint32{0, 9, 55}})
	if len(s.caught) != 0 || len(s.wake) != 1 {
		t.Fatalf("caught %d, extra looks %d", len(s.caught), len(s.wake))
	}
}
