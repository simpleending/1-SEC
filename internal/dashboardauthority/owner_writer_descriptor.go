package dashboardauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

// WriterDescriptor is server-only bootstrap metadata for an independently
// authenticated and pinned child. It conveys no bearer authorization and no
// native reader IDs, issuer claims, private key, or receiver receipt.
type WriterDescriptor struct {
	Tenant          string `json:"tenant"`
	Instance        string `json:"instance"`
	Grant           string `json:"grant"`
	Epoch           uint64 `json:"epoch"`
	Incarnation     string `json:"incarnation"`
	Binding         string `json:"binding"`
	Authority       string `json:"authority"`
	OwnerSession    string `json:"ownerSession"`
	Writer          string `json:"writer"`
	Viewer          string `json:"viewer"`
	WriterKeyID     string `json:"writerKeyId"`
	WriterSPKI      string `json:"writerSpki"`
	DescriptorKeyID string `json:"descriptorKeyId"`
	Nonce           string `json:"nonce"`
	StartsMS        int64  `json:"startsMs"`
	ExpiresMS       int64  `json:"expiresMs"`
	Signature       string `json:"signature"`
}

func writerDescriptorPreimage(d WriterDescriptor) []byte {
	raw, _ := json.Marshal([]any{"1sec-local-writer-descriptor-v1", d.DescriptorKeyID, d.Binding, d.Authority, d.OwnerSession,
		d.Tenant, d.Instance, d.Grant, d.Epoch, d.Incarnation, d.Writer, d.Viewer, d.WriterKeyID, d.WriterSPKI, d.Nonce, d.StartsMS, d.ExpiresMS})
	return raw
}

func ownerSessionDigest(offer OwnerOffer, w OwnerSessionWitness) string {
	raw, _ := json.Marshal([]any{"1sec-local-owner-session-v1", offer.Scope.Tenant, offer.Scope.Instance, offer.Epoch,
		hex.EncodeToString(offer.Scope.Incarnation[:]), hex.EncodeToString(w.Subject[:]),
		hex.EncodeToString(w.Session[:]), hex.EncodeToString(w.Revision[:]), hex.EncodeToString(offer.Nonce[:])})
	return digest(raw)
}

// WriterAuthorityPin is the parent's separate, current commitment for an
// authenticated protected bootstrap. Compare it out of band to the
// descriptor; do not construct this pin from an incoming descriptor.
type WriterAuthorityPin struct {
	Binding         string `json:"binding"`
	Authority       string `json:"authority"`
	OwnerSession    string `json:"ownerSession"`
	Epoch           uint64 `json:"epoch"`
	WriterKeyID     string `json:"writerKeyId"`
	DescriptorKeyID string `json:"descriptorKeyId"`
	Nonce           string `json:"nonce"`
	StartsMS        int64  `json:"startsMs"`
	ExpiresMS       int64  `json:"expiresMs"`
}

// deriveWriterAuthorityPin is called only inside the actual native Fleet
// writer fence. The private claim list is a preimage, not a wire payload.
func (s *parentState) deriveWriterAuthorityPin(b Binding, offer OwnerOffer, w OwnerSessionWitness) (WriterAuthorityPin, bool) {
	start, end := ownerCeilMS(b.EnabledAt), ownerMS(b.ExpiresAt)
	if end <= start || start >= offer.ExpiresMS || end > offer.BindingExpiresMS ||
		!live(w.Lost) || s.writerID == offer.DescriptorKeyID || b.Scope != offer.Scope || b.Epoch != offer.Epoch {
		return WriterAuthorityPin{}, false
	}
	claims := [3][]any{}
	for i, c := range s.claims {
		claims[i] = []any{c.Permission, s.bindings[i].GrantHex(), c.NamedOperator,
			hex.EncodeToString(c.Subject[:]), hex.EncodeToString(c.Session[:]), hex.EncodeToString(c.Revision[:]), ownerMS(c.ExpiresAt)}
	}
	preimage, _ := json.Marshal([]any{"1sec-local-authority-v1", s.writerScope, b.Epoch,
		hex.EncodeToString(b.Scope.Incarnation[:]), s.writerID, start, end, hex.EncodeToString(offer.LocalConsent[:]), claims})
	return WriterAuthorityPin{Binding: s.writerScope, Authority: digest(preimage), OwnerSession: ownerSessionDigest(offer, w),
		Epoch: b.Epoch, WriterKeyID: s.writerID, DescriptorKeyID: offer.DescriptorKeyID, Nonce: hex.EncodeToString(offer.Nonce[:]),
		StartsMS: start, ExpiresMS: end}, true
}

// CurrentOwnerWriterPin reprojects from the verified owner's current
// protected broker and native registry. It takes no descriptor from the
// caller and cannot work for a generic broker or an expired owner lease.
// The trusted launcher must convey it independently on its authenticated
// child bootstrap path; an ordinary message with a pin is not that path.
func (p *Parent) CurrentOwnerWriterPin(ctx context.Context) (WriterAuthorityPin, bool) {
	if p == nil || p.state == nil {
		return WriterAuthorityPin{}, false
	}
	owner, ok := p.state.broker.(*verifiedOwnerBroker)
	if !ok || owner == nil {
		return WriterAuthorityPin{}, false
	}
	var pin WriterAuthorityPin
	if !p.Lease(FleetWrite).WithNative(ctx, FleetWrite, func(b Binding) bool {
		var current bool
		pin, current = p.state.deriveWriterAuthorityPin(b, owner.offer, owner.witness)
		return current
	}) {
		return WriterAuthorityPin{}, false
	}
	return pin, true
}

func (p *Parent) signWriterDescriptor(ctx context.Context, offer OwnerOffer, w OwnerSessionWitness,
	key ed25519.PrivateKey) (WriterDescriptor, bool) {
	var d WriterDescriptor
	writer := p.Lease(FleetWrite)
	ok := writer.WithNative(ctx, FleetWrite, func(b Binding) bool {
		s := p.state
		pin, ok := s.deriveWriterAuthorityPin(b, offer, w)
		if !ok || ownerMS(s.now()) >= offer.ExpiresMS {
			return false
		}
		d = WriterDescriptor{Tenant: b.Scope.Tenant, Instance: b.Scope.Instance, Grant: b.GrantHex(), Epoch: pin.Epoch,
			Incarnation: hex.EncodeToString(b.Scope.Incarnation[:]), Binding: pin.Binding, Authority: pin.Authority, OwnerSession: pin.OwnerSession,
			Writer: b.NamedOperator, Viewer: s.bindings[FleetRead-1].NamedOperator,
			WriterKeyID: pin.WriterKeyID, WriterSPKI: base64.StdEncoding.EncodeToString(s.publicDER),
			DescriptorKeyID: pin.DescriptorKeyID, Nonce: pin.Nonce, StartsMS: pin.StartsMS, ExpiresMS: pin.ExpiresMS}
		d.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, writerDescriptorPreimage(d)))
		return true
	})
	if !ok {
		return WriterDescriptor{}, false
	}
	return d, true
}

func parseDescriptorKey(der []byte) (ed25519.PublicKey, bool) {
	if len(der) != 44 {
		return nil, false
	}
	obj, err := x509.ParsePKIXPublicKey(der)
	key, ok := obj.(ed25519.PublicKey)
	if err != nil || !ok || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return nil, false
	}
	canonical, err := x509.MarshalPKIXPublicKey(key)
	return key, err == nil && bytes.Equal(canonical, der)
}

// DecodeWriterDescriptor expects only the canonical server-side envelope.
// Duplicate/case-variant fields, extra fields, nulls and trailing bytes fail
// the exact byte round trip. Call VerifyWriterDescriptor before use.
func DecodeWriterDescriptor(raw []byte) (WriterDescriptor, bool) {
	var d WriterDescriptor
	if len(raw) == 0 || len(raw) > 2048 || json.Unmarshal(raw, &d) != nil {
		return WriterDescriptor{}, false
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, raw) {
		return WriterDescriptor{}, false
	}
	return d, true
}

// VerifyWriterDescriptor accepts only the independently pinned native
// offer and the exact already-authenticated owner witness from the protected
// launcher. A self-declared descriptor key is never an enrollment root.
// This verifies bootstrap integrity/expiry, not current receiver access,
// transaction acknowledgement, or distributed revocation.
func VerifyWriterDescriptor(d WriterDescriptor, pinned OwnerOffer, w OwnerSessionWitness, now time.Time) bool {
	if len(pinned.DescriptorSPKI) != 44 {
		return false
	}
	at := ownerMS(now)
	if w.Scope != pinned.Scope || w.Epoch != pinned.Epoch || !live(w.Lost) ||
		w.Subject == ([16]byte{}) || w.Session == ([16]byte{}) || w.Revision == ([16]byte{}) ||
		d.Tenant != pinned.Scope.Tenant || d.Instance != pinned.Scope.Instance ||
		d.Epoch != pinned.Epoch || d.Epoch == 0 || d.Epoch > maxGrantEpoch ||
		d.Incarnation != hex.EncodeToString(pinned.Scope.Incarnation[:]) ||
		d.Writer != pinned.Writer || d.Viewer != pinned.Viewer || !safeNamed(d.Writer) || !safeNamed(d.Viewer) ||
		d.Nonce != hex.EncodeToString(pinned.Nonce[:]) || d.OwnerSession != ownerSessionDigest(pinned, w) ||
		d.StartsMS < pinned.IssuedMS || d.StartsMS >= pinned.ExpiresMS || at < d.StartsMS ||
		d.ExpiresMS <= at || d.ExpiresMS > pinned.BindingExpiresMS || d.ExpiresMS > ownerMS(w.ExpiresAt) ||
		!validHex(d.Authority) || len(d.Grant) != 32 || len(d.WriterSPKI) != 60 || len(d.Signature) != 86 ||
		d.DescriptorKeyID != pinned.DescriptorKeyID || d.DescriptorKeyID != digest(pinned.DescriptorSPKI) ||
		d.DescriptorKeyID == d.WriterKeyID {
		return false
	}
	grant, err := hex.DecodeString(d.Grant)
	if err != nil || hex.EncodeToString(grant) != d.Grant || bytes.Equal(grant, make([]byte, 16)) {
		return false
	}
	body, _ := json.Marshal([3]string{d.Tenant, d.Instance, d.Grant})
	if d.Binding != digest(body) {
		return false
	}
	writerDER, err := base64.StdEncoding.DecodeString(d.WriterSPKI)
	if err != nil || base64.StdEncoding.EncodeToString(writerDER) != d.WriterSPKI || digest(writerDER) != d.WriterKeyID {
		return false
	}
	if _, ok := parseDescriptorKey(writerDER); !ok {
		return false
	}
	key, ok := parseDescriptorKey(pinned.DescriptorSPKI)
	sig, err := base64.RawURLEncoding.DecodeString(d.Signature)
	return ok && err == nil && len(sig) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(sig) == d.Signature && ed25519.Verify(key, writerDescriptorPreimage(d), sig)
}

// VerifyPinnedWriterDescriptor is the protected child's bootstrap check.
// expected must come from the currently authenticated parent on the
// separate protected handoff, never from the descriptor itself. No receipt
// or receiver store action is authorized by this metadata check alone.
func VerifyPinnedWriterDescriptor(d WriterDescriptor, offer OwnerOffer, w OwnerSessionWitness,
	expected WriterAuthorityPin, now time.Time) bool {
	return expected == (WriterAuthorityPin{Binding: d.Binding, Authority: d.Authority, OwnerSession: d.OwnerSession, Epoch: d.Epoch,
		WriterKeyID: d.WriterKeyID, DescriptorKeyID: d.DescriptorKeyID, Nonce: d.Nonce, StartsMS: d.StartsMS, ExpiresMS: d.ExpiresMS}) &&
		VerifyWriterDescriptor(d, offer, w, now)
}
