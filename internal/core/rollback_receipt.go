package core

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// RollbackReceipt records an attempt separately from the original decision.
// A successful command return leaves the external effect unverified.
type RollbackReceipt struct {
	ID       string     `json:"id"`
	RecordID string     `json:"record_id"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	Attempt  string     `json:"attempt"`
	Effect   string     `json:"effect"`
}

var (
	ErrRollbackMissing     = errors.New("enforcement record not found")
	ErrRollbackStatus      = errors.New("can only roll back successful actions")
	ErrRollbackUnsupported = errors.New("rollback not supported for this action type")
	ErrRollbackRequested   = errors.New("rollback already requested; inspect its receipt before taking further action")
	ErrRollbackFailed      = errors.New("rollback command failed; external effect unknown")
)

// RollbackRecord uses only the existing local action set. Commands from
// the dashboard remain restricted to their original IP-only operation.
func (re *ResponseEngine) RollbackRecord(id string, ipOnly bool) (RollbackReceipt, error) {
	return re.rollbackRecord(id, ipOnly, func(r ResponseRecord) error {
		switch r.Action {
		case ActionBlockIP:
			return re.blocks.release(r.Target, re.logger)
		case ActionDisableUser:
			return ExportedEnableUser(r.Target, re.logger)
		case ActionQuarantineFile:
			return r.quarantine.restore()
		default:
			return ErrRollbackUnsupported
		}
	}, func(r ResponseRecord) bool {
		switch r.Action {
		case ActionBlockIP:
			return re.blocks.effect(r.Target) == EffectRuleMissing
		case ActionQuarantineFile:
			return r.quarantine.restored()
		}
		return false
	})
}

func (re *ResponseEngine) rollbackRecord(id string, ipOnly bool, apply func(ResponseRecord) error, readback func(ResponseRecord) bool) (RollbackReceipt, error) {
	var receipt RollbackReceipt
	var target ResponseRecord
	re.mu.Lock()
	for i, r := range re.records {
		if r.ID != id {
			continue
		}
		if r.Status != ActionStatusSuccess {
			re.mu.Unlock()
			return receipt, ErrRollbackStatus
		}
		canUndoIP := r.Action == ActionBlockIP && r.Target != ""
		canUndoLocal := !ipOnly && (r.Action == ActionDisableUser || r.Action == ActionQuarantineFile)
		if !canUndoIP && !canUndoLocal {
			re.mu.Unlock()
			return receipt, ErrRollbackUnsupported
		}
		if r.Rollback != nil {
			previous := *r.Rollback
			re.mu.Unlock()
			return previous, ErrRollbackRequested
		}
		receipt = RollbackReceipt{ID: uuid.NewString(), RecordID: id, Started: time.Now().UTC(), Attempt: "in_progress", Effect: "unknown"}
		target = *r
		snapshot := target
		pending := receipt
		snapshot.Rollback = &pending
		re.records[i] = &snapshot
		break
	}
	re.mu.Unlock()
	if receipt.ID == "" {
		return receipt, ErrRollbackMissing
	}
	// The external operation must never hold the engine mutex. Publish immutable
	// snapshots so earlier readers and the original observer report cannot change.
	var result error
	if err := apply(target); err != nil {
		receipt.Attempt = "failed"
		result = ErrRollbackFailed
	} else {
		receipt.Attempt = "returned"
		if readback != nil && readback(target) {
			receipt.Effect = "verified"
		}
	}
	finished := time.Now().UTC()
	receipt.Finished = &finished
	re.mu.Lock()
	for i, r := range re.records {
		if r.ID == id && r.Rollback != nil && r.Rollback.ID == receipt.ID {
			updated := *r
			updated.Rollback = &receipt
			re.records[i] = &updated
			break
		}
	}
	re.mu.Unlock()
	re.logger.Info().Str("record_id", id).Str("rollback_id", receipt.ID).Str("attempt", receipt.Attempt).Str("effect", receipt.Effect).Msg("rollback receipt")
	return receipt, result
}
