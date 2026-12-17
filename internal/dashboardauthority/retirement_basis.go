package dashboardauthority

import (
	"context"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// FleetRetirementBasis is opaque, process-local provenance that the exact
// original verified parent existed as a live enrolled writer. It confers no
// Fleet, web, recovery, or retirement permission; a separate protected owner
// retirement authority must hold its own fence at any actual journal marker.
// Do not serialize it or reconstruct it from a receipt or writer descriptor.
type FleetRetirementBasis struct {
	parent *parentState
	pin    WriterAuthorityPin
}

func (p *Parent) CaptureFleetRetirementBasis(ctx context.Context) (FleetRetirementBasis, bool) {
	pin, ok := p.CurrentOwnerWriterPin(ctx)
	if !ok {
		return FleetRetirementBasis{}, false
	}
	return FleetRetirementBasis{parent: p.state, pin: pin}, true
}

// WithClosedOriginalOwner checks the same original owner/registry/exact scope
// after local writer admission closed and the signer was cleared. It does not
// keep that writer or a dashboard read live, prove remote drain, or turn a
// close notification into an ACK. It must run *inside* a separate current
// retirement authority. The mark is synchronous, trusted and contains no disk
// or network I/O. This orders entry at the local marker only.
func (b FleetRetirementBasis) WithClosedOriginalOwner(ctx context.Context, expected WriterAuthorityPin, mark func() bool) bool {
	s := b.parent
	if s == nil || ctx == nil || ctx.Err() != nil || b.pin != expected || mark == nil {
		return false
	}
	owner, ok := s.broker.(*verifiedOwnerBroker)
	if !ok || owner == nil {
		return false
	}
	writer := s.bindings[FleetWrite-1]
	claim := s.claims[FleetWrite-1]
	var result bool
	err := s.registry.WithPermission(s.actor[FleetWrite-1], core.PermissionEngine, func(actor core.OperatorInfo) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		local := func() bool {
			at := s.now().UTC()
			return s.stopped && !live(s.done) && len(s.key) == 0 && ctx.Err() == nil &&
				live(s.local) && live(s.account) && live(s.engine) &&
				time.Now().Before(actor.ExpiresAt) && !at.Before(writer.EnabledAt) && at.Before(writer.ExpiresAt)
		}
		if !local() {
			return nil
		}
		calls, marked := 0, false
		admitted := owner.WithCurrent(ctx, claim, func(now AccountClaim) bool {
			calls++
			if calls != 1 || now != claim || !local() {
				return false
			}
			actual, qualified := s.deriveWriterAuthorityPin(writer, owner.offer, owner.witness)
			if !qualified || actual != expected || !local() {
				return false
			}
			marked = mark()
			return marked
		})
		result = admitted && calls == 1 && marked
		return nil
	})
	return err == nil && result
}
