package fleetoutbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

const (
	retirementAckMaxBytes = 1024
	retirementAckWindow   = 30 * time.Second
)

type retirementReceipt struct {
	KeyID     string `json:"keyId"`
	Binding   string `json:"binding"`
	Epoch     uint64 `json:"epoch"`
	Authority string `json:"authority"`
	RequestID string `json:"requestId"`
	Watermark uint64 `json:"watermark"`
	State     string `json:"state"`
	Signature string `json:"signature"`
}

// Receiver trust belongs to the independently authenticated local authority,
// not to the wire and not to the writer. Change generation on replacement,
// revocation, or any new issuance, even when the public key bytes are reused.
type retirementReceiverTrust struct {
	key        ed25519.PublicKey
	generation [16]byte
	expiresAt  time.Time
}

// The expected checkpoint and current trust come from authoritative local
// state, never from fields in the receipt this intent is about to verify.
type retirementTarget struct {
	binding, authority, requestID string
	epoch, watermark              uint64
	receiverKeyID                 string
	receiverTrustGeneration       [16]byte
	receiverTrustExpiresMS        int64
	writerPinCommitment           [sha256.Size]byte
}

// This private result is an authenticated receiver retirement receipt,
// not an action, execution, verified policy effect, or sender checkpoint.
type confirmedRetirement struct{ target retirementTarget }

// The host supplies its current independently authorized pending checkpoint
// and non-revoked receiver trust, never the caller's echoed want. Call mark
// once, synchronously under that exact transition fence. It performs no I/O.
// For restart recovery, return true only after atomically and durably consuming
// that pending request with its receiver trust in the local journal. Missing,
// stale, terminal/ambiguous or unavailable state must deny. No host
// implementation is registered; do not call verify while holding that fence.
type retirementFence func(ctx context.Context, want retirementTarget, mark func(current retirementTarget) bool) (committed bool)

type pendingRetirement struct{ state *retirementVerification }
type retirementVerification struct {
	mu                sync.Mutex
	used              bool
	target            retirementTarget
	public            ed25519.PublicKey
	offered, deadline time.Time
	now               func() time.Time
}

// Domain-separated local commitment; neither the pin nor this digest is
// added to the receiver's signed wire. Preserve all exact bootstrap fields.
func retirementWriterPinCommitment(pin dashboardauthority.WriterAuthorityPin) [sha256.Size]byte {
	raw, _ := json.Marshal([]any{"1sec-retirement-original-writer-pin-v1", pin.Binding, pin.Authority, pin.OwnerSession, pin.Epoch,
		pin.WriterKeyID, pin.DescriptorKeyID, pin.Nonce, pin.StartsMS, pin.ExpiresMS})
	return sha256.Sum256(raw)
}

func newPendingRetirement(pin dashboardauthority.WriterAuthorityPin, requestID string, watermark *uint64,
	receiver retirementReceiverTrust, offered, requestDeadline time.Time, now func() time.Time) *pendingRetirement {
	if watermark == nil || *watermark > maxSequence || now == nil || len(receiver.key) != ed25519.PublicKeySize ||
		receiver.generation == ([16]byte{}) || bytes.Equal(receiver.key, make([]byte, ed25519.PublicKeySize)) ||
		!validLocalFleetDigest(pin.Binding) || !validLocalFleetDigest(pin.Authority) || !validLocalFleetDigest(requestID) ||
		!validLocalFleetDigest(pin.WriterKeyID) || !validLocalFleetDigest(pin.DescriptorKeyID) || pin.WriterKeyID == pin.DescriptorKeyID ||
		!validLocalFleetDigest(pin.OwnerSession) || !validLocalFleetDigest(pin.Nonce) ||
		pin.Epoch == 0 || pin.Epoch > maxSequence || pin.StartsMS < 0 || pin.ExpiresMS <= pin.StartsMS ||
		offered.Before(time.UnixMilli(pin.StartsMS)) {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(receiver.key)
	if err != nil {
		return nil
	}
	keyID := digestHex(der)
	if keyID == pin.WriterKeyID || keyID == pin.DescriptorKeyID {
		return nil
	}
	receiverExpiresMS := receiver.expiresAt.UnixMilli()
	deadline := offered.Add(retirementAckWindow)
	for _, limit := range []time.Time{time.UnixMilli(receiverExpiresMS), requestDeadline, time.UnixMilli(pin.ExpiresMS)} {
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	at := now()
	if at.Before(offered) || !at.Before(deadline) {
		return nil
	}
	target := retirementTarget{binding: pin.Binding, authority: pin.Authority, requestID: requestID, epoch: pin.Epoch, watermark: *watermark,
		receiverKeyID: keyID, receiverTrustGeneration: receiver.generation, receiverTrustExpiresMS: receiverExpiresMS,
		writerPinCommitment: retirementWriterPinCommitment(pin)}
	return &pendingRetirement{&retirementVerification{target: target, public: bytes.Clone(receiver.key),
		offered: offered, deadline: deadline, now: now}}
}

func retirementReceiptBytes(r retirementReceipt) []byte {
	raw, _ := json.Marshal([]any{"1sec-local-revoke-v1", r.KeyID, r.Binding, r.Epoch, r.Authority, r.RequestID, r.Watermark, r.State})
	return raw
}

// The object need not arrive in a specific field order. Its preimage is
// canonical. Reject duplicate/case-aliased/unknown keys, null placeholders,
// truncated values, appended objects and oversized responses.
func decodeRetirementReceipt(raw []byte) (retirementReceipt, bool) {
	var r retirementReceipt
	if len(raw) == 0 || len(raw) > retirementAckMaxBytes {
		return r, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	begin, err := d.Token()
	if err != nil || begin != json.Delim('{') {
		return r, false
	}
	fields := map[string]any{"keyId": &r.KeyID, "binding": &r.Binding, "epoch": &r.Epoch, "authority": &r.Authority,
		"requestId": &r.RequestID, "watermark": &r.Watermark, "state": &r.State, "signature": &r.Signature}
	for d.More() {
		item, err := d.Token()
		name, ok := item.(string)
		ptr := fields[name]
		var value json.RawMessage
		if err != nil || !ok || ptr == nil || d.Decode(&value) != nil || string(value) == "null" || json.Unmarshal(value, ptr) != nil {
			return retirementReceipt{}, false
		}
		delete(fields, name)
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(fields) != 0 || d.Decode(new(any)) != io.EOF {
		return retirementReceipt{}, false
	}
	return r, true
}

func (s *retirementVerification) authentic(raw []byte) bool {
	r, ok := decodeRetirementReceipt(raw)
	t := s.target
	if !ok || r.KeyID != t.receiverKeyID || r.Binding != t.binding || r.Authority != t.authority || r.RequestID != t.requestID ||
		r.Epoch != t.epoch || r.Watermark != t.watermark || r.State != "revoked" || len(r.Signature) != 86 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(sig) == r.Signature && ed25519.Verify(s.public, retirementReceiptBytes(r), sig)
}

// No request, owner lease mutation, receiver storage or interpretation
// of a close notification as an ACK occurs here. The one local acceptance
// mark belongs to exactly the expected retired epoch and cannot complete
// a different/new grant. A failed or unavailable fence proves nothing.
func (p *pendingRetirement) verify(ctx context.Context, raw []byte, fence retirementFence) (confirmedRetirement, bool) {
	if p == nil || p.state == nil || ctx == nil || ctx.Err() != nil || fence == nil {
		return confirmedRetirement{}, false
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	qualified := func() bool {
		at := s.now()
		return !s.used && ctx.Err() == nil && !at.Before(s.offered) && at.Before(s.deadline)
	}
	if !qualified() || !s.authentic(raw) {
		return confirmedRetirement{}, false
	}
	calls, committed := 0, false
	ok := fence(ctx, s.target, func(current retirementTarget) bool {
		calls++
		if calls != 1 || current != s.target || !qualified() {
			return false
		}
		s.used, committed = true, true
		return true
	})
	if !ok || calls != 1 || !committed {
		return confirmedRetirement{}, false
	}
	return confirmedRetirement{target: s.target}, true
}
