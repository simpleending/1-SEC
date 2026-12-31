package runtime

import (
	"context"
	"encoding/binary"
	"errors"
	"time"
)

// KernelProcessStatus counts Linux connector notifications, including threads.
// It does not claim an observed exec was inspected or belongs to a new process.
type KernelProcessStatus struct {
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Forks       uint64 `json:"forks"`
	Execs       uint64 `json:"execs"`
	Exits       uint64 `json:"exits"`
	LossSignals uint64 `json:"loss_signals"`
	ExtraPolls  uint64 `json:"extra_polls"`
}

type kernelSignal uint8

const (
	idle kernelSignal = iota
	subscribed
	forkSeen
	execSeen
	exitSeen
	streamLoss
	streamClosed
	subscriptionRejected
)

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

// Parse only the type and acknowledgement. Never retain process identifiers,
// arguments or other payload fields. cn_proc sends one event per datagram.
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
	case 0x80000000:
		if len(b) < 68 {
			return streamLoss
		}
		return exitSeen
	default:
		return idle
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
				pending = true
			}
		}
		s.mu.Unlock()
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
