package fleetoutbox

import (
	"context"

	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// verifyForRetiredParent is the unregistered isolated host consume seam.
// The opaque basis must come from the original live protected Parent and
// still prove local owner/closed-writer continuity at the marker. Current
// retirement authority/receiver trust comes independently from the protected
// host; writer enrollment or this provenance is never that authority.
func (j retirementJournal) verifyForRetiredParent(ctx context.Context, basis dashboardauthority.FleetRetirementBasis,
	pin dashboardauthority.WriterAuthorityPin, pending *pendingRetirement, raw []byte,
	current retirementJournalAuthority) (confirmedRetirement, bool) {
	if pending == nil || pending.state == nil {
		return confirmedRetirement{}, false
	}
	intent := pending.state.target
	if intent.binding != pin.Binding || intent.authority != pin.Authority || intent.epoch != pin.Epoch ||
		intent.writerPinCommitment != retirementWriterPinCommitment(pin) {
		return confirmedRetirement{}, false
	}
	return j.verifyAtLocalMark(ctx, pending, raw, current, func(mark func() bool) bool {
		return basis.WithClosedOriginalOwner(ctx, pin, mark)
	})
}
