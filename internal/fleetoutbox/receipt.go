package fleetoutbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

type receipt struct {
	KeyID, Binding     string
	Epoch, First, Last uint64
	Digest             string
	Watermark          uint64
	Signature          string
}

func digestHex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
func scopeBinding(s grantScope) string {
	// Exact review-vector convention. Enrollment must permanently bind this
	// grant+epoch to the named writer; an HTTP route must not accept scope input.
	b, _ := json.Marshal([3]string{s.tenant, s.instance, s.grant})
	return digestHex(b)
}
func receiptBytes(r receipt) []byte {
	body, _ := json.Marshal([]any{"fleet-receipt-lab-v1", r.KeyID, r.Binding, r.Epoch, r.First, r.Last, r.Digest, r.Watermark})
	return body
}

func validSignature(key ed25519.PublicKey, r receipt) bool {
	if len(key) != ed25519.PublicKeySize || len(r.Signature) != 86 || len(r.KeyID) != 64 || len(r.Binding) != 64 || len(r.Digest) != 64 ||
		r.Epoch == 0 || r.Epoch > maxSequence || r.First == 0 || r.Last < r.First || r.Last > maxSequence || r.Watermark != r.Last {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(sig) == r.Signature &&
		ed25519.Verify(key, receiptBytes(r), sig)
}

func (s *spool) accept(r receipt) bool {
	if s == nil || r.KeyID != s.keyID || r.Binding != s.binding || r.Epoch != s.grant.scope.epoch || !validSignature(s.key, r) {
		return false
	}
	return s.transact(s.now().UTC(), func(j *journal) bool {
		if j.acked != 0 && r == j.lastReceipt {
			return true
		}
		p := j.pending
		if p.first == 0 || r.First != p.first || r.Last != p.last || r.Digest != p.digest ||
			r.First != j.acked+1 || p.count < 0 || p.count > len(j.rows) || (!p.expired && p.count == 0) {
			return false
		}
		for _, row := range j.rows[:p.count] {
			if row.kind == "alert" || row.kind == "response" {
				if len(j.seenRefs) == spoolLimit {
					j.seenRefs = append([]string(nil), j.seenRefs[1:]...)
				}
				j.seenRefs = append(j.seenRefs, row.ref)
			}
		}
		j.discardPrefix(p.count)
		j.acked, j.lastReceipt, j.pending = r.Watermark, r, pendingBatch{}
		return true
	})
}
