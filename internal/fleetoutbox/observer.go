package fleetoutbox

import (
	"encoding/hex"
	"strings"
	"time"
)

// Private observer comparison only. A sender-owned execution record and a
// signed batch receipt do not authorize the receiver to claim an effect.
type observerID [16]byte

type effectBinding struct {
	scope                               grantScope
	alertRef, responseRef               string
	action                              string
	attempt, targetGeneration, executor observerID
	actionAt                            time.Time
}

type observerResult uint8

const (
	effectUnverified observerResult = iota
	effectPrevented
	effectPartial
	effectContradicted
)

type effectObservation struct {
	binding       effectBinding
	observer      observerID
	observedAt    time.Time
	result        observerResult
	bytesKnown    bool
	receivedBytes uint64
}

func opaqueRef(label, prefix string) bool {
	if len(label) != 34 || !strings.HasPrefix(label, prefix) {
		return false
	}
	raw, err := hex.DecodeString(label[2:])
	return err == nil && hex.EncodeToString(raw) == label[2:]
}

// The future independent authority must authenticate the exact full
// observation, not merely look up an observer name. The result here is
// review evidence only and never sets the Fleet item's public effect.
func compareObservation(active consent, expected effectBinding, proof effectObservation, now time.Time,
	independent func(effectObservation) bool) observerResult {
	if !active.live(now) || expected.scope != active.scope || proof.binding != expected || independent == nil ||
		!opaqueRef(expected.alertRef, "a_") || !opaqueRef(expected.responseRef, "r_") || expected.action != "deny_export" ||
		expected.attempt == (observerID{}) || expected.targetGeneration == (observerID{}) || expected.executor == (observerID{}) ||
		proof.observer == (observerID{}) || proof.observer == expected.executor ||
		expected.actionAt.Before(active.enabledAt) || proof.observedAt.Before(expected.actionAt) ||
		proof.observedAt.After(now) || now.Sub(proof.observedAt) > 2*time.Minute ||
		proof.receivedBytes > maxSequence || (!proof.bytesKnown && proof.receivedBytes != 0) {
		return effectUnverified
	}
	if proof.result != effectPrevented && proof.result != effectPartial && proof.result != effectContradicted {
		return effectUnverified
	}
	if (proof.result == effectPrevented && (!proof.bytesKnown || proof.receivedBytes != 0)) ||
		(proof.result == effectPartial && proof.bytesKnown && proof.receivedBytes == 0) || !independent(proof) {
		return effectUnverified
	}
	return proof.result
}
