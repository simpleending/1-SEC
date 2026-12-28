package runtime

import (
	"context"
	"encoding/binary"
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
			return streamClosed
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

func (s *processSensor) readKernel(ctx context.Context, feed kernelFeed) {
	defer feed.close()
	deadline := s.now().Add(3 * time.Second)
	var lastWake time.Time
	active := false
	for ctx.Err() == nil {
		signal := feed.next()
		now := s.now()
		if signal == streamClosed {
			s.kernelFailure("connector_closed")
			return
		}
		if !active && !now.Before(deadline) {
			s.kernelFailure("no_ack")
			return
		}
		if signal == idle {
			continue
		}
		s.mu.Lock()
		k := s.status.Kernel
		if signal == subscribed {
			active = true
			if k.LossSignals == 0 {
				k.State = "observed"
			}
		} else if signal == streamLoss {
			k.State, k.Reason = "degraded", "incomplete_stream"
			k.LossSignals++
		} else if active {
			switch signal {
			case forkSeen:
				k.Forks++
			case exitSeen:
				k.Exits++
			case execSeen:
				k.Execs++
				// Coalesce bursts. Only the existing poller reads the table and
				// shares its per-minute budget with regular polls.
				if lastWake.IsZero() || now.Sub(lastWake) >= 500*time.Millisecond {
					select {
					case s.wake <- struct{}{}:
						lastWake = now
					default:
					}
				}
			}
		}
		s.mu.Unlock()
	}
}
