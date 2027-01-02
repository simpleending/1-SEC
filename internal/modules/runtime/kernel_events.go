package runtime

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// KernelProcessStatus counts Linux connector notifications, including threads.
// On Windows, Execs counts the records of program starts.
// Inspected counts the execs whose program could still be read.
type KernelProcessStatus struct {
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Forks       uint64 `json:"forks"`
	Execs       uint64 `json:"execs"`
	Exits       uint64 `json:"exits"`
	LossSignals uint64 `json:"loss_signals"`
	ExtraPolls  uint64 `json:"extra_polls"`
	Inspected   uint64 `json:"inspected"` // programs read at the moment they started
	Attaches    uint64 `json:"attaches"`  // programs that took control of another one
}

type kernelSignal uint8

const (
	idle kernelSignal = iota
	subscribed
	forkSeen
	execSeen
	exitSeen
	attachSeen
	streamLoss
	streamClosed
	subscriptionRejected
)

// startFeed also names the process of the latest exec notification.
type startFeed interface{ started() uint32 }

// attachFeed names both sides of the latest attach notification.
type attachFeed interface {
	attach() (tracer, target uint32)
}

// caughtStart is a program read as soon as the kernel announced it.
type caughtStart struct {
	entry, parent processEntry
	detail        processDetail
	target        *program // set when this program attached to another one
	recorded      bool     // from a record of Windows, which comes a moment later
}

type kernelFeed interface {
	next() kernelSignal // bounded wait
	close()
}

// Linux UAPI nlmsghdr (16), cn_msg (20), then a multicast operation.
// Use the assigned port as a cookie because the kernel multicasts replies.
func processSubscription(port uint32, listen bool) [40]byte {
	var req [40]byte
	bo := binary.NativeEndian
	bo.PutUint32(req[:], uint32(len(req)))
	bo.PutUint16(req[4:], 3) // NLMSG_DONE
	bo.PutUint32(req[12:], port)
	bo.PutUint32(req[16:], 1) // CN_IDX_PROC
	bo.PutUint32(req[20:], 1) // CN_VAL_PROC
	bo.PutUint32(req[28:], port)
	bo.PutUint16(req[32:], 4)
	op := uint32(2)
	if listen {
		op = 1
	}
	bo.PutUint32(req[36:], op)
	return req
}

// Parse only the type and acknowledgement. cn_proc sends one event per datagram.
func processNotification(b []byte, sender, port uint32) kernelSignal {
	if sender != 0 {
		return idle
	}
	bo := binary.NativeEndian
	if len(b) < 56 || int(bo.Uint32(b)) != len(b) || bo.Uint16(b[4:]) != 3 ||
		bo.Uint32(b[12:]) != 0 || bo.Uint32(b[16:]) != 1 || bo.Uint32(b[20:]) != 1 ||
		int(bo.Uint16(b[32:])) != len(b)-36 {
		return streamLoss
	}
	switch bo.Uint32(b[36:]) {
	case 0:
		if bo.Uint32(b[28:]) != port+1 {
			return idle
		}
		if bo.Uint32(b[52:]) != 0 {
			return subscriptionRejected
		}
		return subscribed
	case 1:
		if len(b) < 68 {
			return streamLoss
		}
		return forkSeen
	case 2:
		if len(b) < 60 {
			return streamLoss
		}
		return execSeen
	case 0x100:
		if len(b) < 68 {
			return streamLoss
		}
		if _, tracer := attachedProcesses(b); tracer == 0 {
			return idle // let go again
		}
		return attachSeen
	case 0x80000000:
		if len(b) < 68 {
			return streamLoss
		}
		return exitSeen
	default:
		return idle
	}
}

// startedProcess is the thread group of an exec notification.
func startedProcess(b []byte) uint32 { return binary.NativeEndian.Uint32(b[56:]) }

func attachedProcesses(b []byte) (target, tracer uint32) {
	return binary.NativeEndian.Uint32(b[56:]), binary.NativeEndian.Uint32(b[64:])
}

// catchAttach reads a program that took control of another one, as a debugger does.
func (s *processSensor) catchAttach(tracer, target uint32) {
	source, ok := s.source.(interface {
		entry(uint32) (processEntry, bool, error)
	})
	if !ok || s.caught == nil || tracer == target {
		return
	}
	read := func(pid uint32) program {
		entry, _, err := source.entry(pid)
		if err != nil {
			return program{}
		}
		return program{entry: entry, detail: s.source.detail(entry)}
	}
	from, to := read(tracer), read(target)
	if from.entry.name == "" {
		return
	}
	c := caughtStart{entry: from.entry, detail: from.detail, target: &to}
	c.parent, _, _ = source.entry(from.entry.ppid)
	select {
	case s.caught <- c:
	default:
	}
}

// catch reads a program that has just started. A command such as "cat" ends
// long before the next look at the process table. False means it was too late.
func (s *processSensor) catch(pid uint32) bool {
	source, ok := s.source.(interface {
		entry(uint32) (processEntry, bool, error)
	})
	if !ok || pid == 0 || s.caught == nil {
		return false
	}
	entry, kernel, err := source.entry(pid)
	if err != nil || kernel || entry.name == "" {
		return false
	}
	c := caughtStart{entry: entry, detail: s.source.detail(entry)}
	c.parent, _, _ = source.entry(entry.ppid)
	if s.files != nil { // it may have ended when its opened files are judged
		kept := c.detail
		if len(kept.commandLine) > maxShownCommandBytes+1 {
			kept.commandLine = strings.Clone(kept.commandLine[:maxShownCommandBytes+1]) // thousands are remembered
		}
		s.files.recent.Add(pid, program{entry: entry, detail: kept, parent: c.parent.name})
		if box := c.detail.place.container; box != "" {
			if _, watched := s.files.boxes.Load(box); !watched {
				s.files.newBox.Store(true)
			}
		}
	}
	if c.detail.commandLine == "" {
		return false
	}
	select {
	case s.caught <- c:
		return true
	default: // the checks are behind; the next look at the table still finds what is left
		s.tooMany.Add(1)
		return false
	}
}

func (s *processSensor) kernelFailure(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status.Kernel.State, s.status.Kernel.Reason = "unavailable", reason
}

// Keep polling independently of the connector. Reconnect only a listener that
// opened successfully or a temporarily unavailable socket. Unsupported hosts
// and permanent permission failures must not make repeated requests.
func (s *processSensor) watchKernel(ctx context.Context, open func() (kernelFeed, error)) {
	backoff := time.Second
	for ctx.Err() == nil {
		feed, err := open()
		if err != nil {
			s.kernelFailure("connector_unavailable")
			var temporary interface{ Temporary() bool }
			if !errors.As(err, &temporary) || !temporary.Temporary() {
				return
			}
		} else {
			start := s.now()
			if !s.readKernel(ctx, feed) || ctx.Err() != nil {
				return
			}
			// A flapping listener must not reset the backoff on each ACK.
			if s.now().Sub(start) >= time.Minute {
				backoff = time.Second
			}
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			backoff = min(2*backoff, time.Minute)
		}
	}
}

// readKernel reports whether to retry. An explicit rejection is terminal.
func (s *processSensor) readKernel(ctx context.Context, feed kernelFeed) bool {
	defer feed.close()
	defer listenFirst()()
	deadline := s.now().Add(3 * time.Second)
	var lastWake time.Time
	active, pending := false, false
	for ctx.Err() == nil {
		signal := feed.next()
		if ctx.Err() != nil {
			return false
		}
		now := s.now()
		if signal == subscriptionRejected {
			s.kernelFailure("connector_unavailable")
			return false
		}
		if signal == streamClosed {
			s.mu.Lock()
			k := s.status.Kernel
			if active {
				k.LossSignals++
			}
			k.State, k.Reason = "unavailable", "connector_closed"
			s.mu.Unlock()
			// The listener is gone, so nothing later can deliver a held-back wake.
			if pending {
				select {
				case s.wake <- struct{}{}:
				default:
				}
			}
			return true
		}
		if !active && !now.Before(deadline) {
			s.kernelFailure("no_ack")
			return true
		}
		if signal == idle && !pending {
			continue
		}
		s.mu.Lock()
		k := s.status.Kernel
		switch {
		case signal == subscribed && !active:
			active = true
			// Once a gap has occurred, a later ACK cannot establish continuous coverage.
			if k.State == "unavailable" && k.LossSignals == 0 {
				k.LossSignals++
			}
			if k.LossSignals == 0 {
				k.State, k.Reason = "observed", ""
			} else {
				k.State, k.Reason = "degraded", "incomplete_stream"
				pending = true
			}
		case signal == streamLoss:
			k.State, k.Reason = "degraded", "incomplete_stream"
			k.LossSignals++
			pending = active
		case active:
			switch signal {
			case forkSeen:
				k.Forks++
			case exitSeen:
				k.Exits++
			case execSeen:
				k.Execs++
			case attachSeen:
				k.Attaches++
			}
		}
		s.mu.Unlock()
		if from, ok := feed.(attachFeed); ok && active && signal == attachSeen {
			s.catchAttach(from.attach())
		}
		if active && signal == execSeen {
			from, ok := feed.(startFeed)
			pending = !(ok && s.catch(from.started())) || pending
		}
		// Keep the trailing edge of a burst, including when the next input is
		// idle. The socket read returns at least every 200 ms. A full wake
		// channel already represents a poll that has not yet begun.
		if pending && (lastWake.IsZero() || now.Sub(lastWake) >= 500*time.Millisecond) {
			select {
			case s.wake <- struct{}{}:
				lastWake = now
			default:
			}
			pending = false
		}
	}
	return false
}
