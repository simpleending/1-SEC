package dashboardauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	ownerOfferAge  = 45 * time.Second
	ownerProofAge  = 2 * time.Minute
	maxOwnerMillis = 253402300799999
)

var ErrOwnerEnrollment = errors.New("protected owner enrollment unavailable")

// OwnerTrust comes only from preapproved native launcher pins. Neither
// issuer key can be taken from a proof or account/browser request.
type OwnerTrust struct {
	EntitlementIssuer, ConsentIssuer ed25519.PublicKey
	ExpiresAt                        time.Time
}

// OwnerOffer is server-only challenge metadata, not a credential. Only its
// public descriptor SPKI is intended to be pinned by the paired child.
type OwnerOffer struct {
	Scope                                 Scope
	Epoch                                 uint64
	Nonce                                 [32]byte
	LocalConsent                          [16]byte
	Writer, Viewer                        string
	IssuedMS, ExpiresMS, BindingExpiresMS int64
	DescriptorKeyID                       string
	DescriptorSPKI                        []byte
}

type EntitlementProof struct {
	Subject, Revision   [16]byte
	IssuedMS, ExpiresMS int64
	Signature           [ed25519.SignatureSize]byte
}

type OwnerConsentProof struct {
	Subject, Session, Revision [16]byte
	EntitlementDigest          string
	IssuedMS, ExpiresMS        int64
	Signature                  [ed25519.SignatureSize]byte
}

// OwnerSessionWitness is supplied by the protected authenticated session
// owner, not from a request, plan label, detached assertion or URL.
// Closing Lost withdraws this verified local witness; durable receiver
// revocation is a different operation.
type OwnerSessionWitness struct {
	Scope                      Scope
	Epoch                      uint64
	Subject, Session, Revision [16]byte
	ExpiresAt                  time.Time
	Lost                       <-chan struct{}
}

type OwnerEnrollment struct{ state *ownerEnrollmentState }

// ownerNativeInstance captures the same native dependencies Parent binds. The
// host owns their installation and must serialize replacement with enrollment;
// these checks detect replacement, not concurrent writes to Engine fields.
type ownerNativeInstance struct {
	operators *core.OperatorRegistry
	pipeline  *core.AlertPipeline
	lifetime  <-chan struct{}
}

func (i ownerNativeInstance) current(e *core.Engine) bool {
	if e == nil || i.operators == nil || i.pipeline == nil || !live(i.lifetime) {
		return false
	}
	ctx := e.Context()
	return ctx != nil && ctx.Done() == i.lifetime && e.Operators == i.operators && e.Pipeline == i.pipeline
}

type ownerEnrollmentState struct {
	mu       sync.Mutex
	used     bool
	engine   *core.Engine
	instance ownerNativeInstance
	plan     Plan
	trust    OwnerTrust
	offer    OwnerOffer
	key      ed25519.PrivateKey
}

func ownerMS(t time.Time) int64 { return t.UTC().UnixMilli() }

func ownerCeilMS(t time.Time) int64 {
	ms := ownerMS(t)
	if !t.Equal(time.UnixMilli(ms)) {
		ms++
	}
	return ms
}

func ownerProofWindow(offer OwnerOffer, issued, expires, at int64) bool {
	return issued >= offer.IssuedMS && issued <= at && expires > at &&
		expires <= maxOwnerMillis && expires-issued <= ownerProofAge.Milliseconds()
}

// The issuer must sign the separate scoped Enterprise entitlement statement,
// not copy flags from requested JSON. The challenge and native incarnation
// disallow recycling an older independent proof into this installation.
func entitlementPreimage(offer OwnerOffer, proof EntitlementProof) []byte {
	raw, _ := json.Marshal([]any{"1sec-local-entitlement-v1", hex.EncodeToString(offer.Nonce[:]),
		offer.Scope.Tenant, offer.Scope.Instance, hex.EncodeToString(offer.Scope.Incarnation[:]), offer.Epoch,
		hex.EncodeToString(proof.Subject[:]), hex.EncodeToString(proof.Revision[:]),
		"enterprise-active", proof.IssuedMS, proof.ExpiresMS})
	return raw
}

// A distinct issuer must authenticate the owner and receive explicit consent
// before signing; the local approval generation is independently earned.
func ownerConsentPreimage(offer OwnerOffer, proof OwnerConsentProof) []byte {
	raw, _ := json.Marshal([]any{"1sec-local-owner-consent-v1", hex.EncodeToString(offer.Nonce[:]),
		offer.Scope.Tenant, offer.Scope.Instance, hex.EncodeToString(offer.Scope.Incarnation[:]), offer.Epoch,
		hex.EncodeToString(proof.Subject[:]), hex.EncodeToString(proof.Session[:]), hex.EncodeToString(proof.Revision[:]),
		hex.EncodeToString(offer.LocalConsent[:]), offer.Writer, offer.Viewer, offer.DescriptorKeyID, proof.EntitlementDigest,
		[3]int{1, 2, 3}, "owner-approved-private-sync", proof.IssuedMS, proof.ExpiresMS})
	return raw
}

// PrepareOwnerEnrollment consumes neither a real key nor a Web account.
// It starts a one-shot challenge only under explicit independent local
// approval, a current named native writer and viewer, and trusted pins.
func PrepareOwnerEnrollment(ctx context.Context, engine *core.Engine, p Plan, trust OwnerTrust) (*OwnerEnrollment, OwnerOffer, error) {
	if ctx == nil || ctx.Err() != nil || engine == nil || !live(p.LocalLoss) || !p.LocalApproved || p.Now == nil ||
		p.Claims != ([3]AccountClaim{}) || !validHex(p.Scope.Tenant) || !validHex(p.Scope.Instance) ||
		strings.Trim(p.Scope.Tenant, "0") == "" || strings.Trim(p.Scope.Instance, "0") == "" ||
		p.Scope.Incarnation == ([16]byte{}) || p.Epoch == 0 || p.Epoch > maxGrantEpoch ||
		!safeNamed(p.Writer.ID) || !safeNamed(p.Viewer.ID) ||
		len(trust.EntitlementIssuer) != ed25519.PublicKeySize || len(trust.ConsentIssuer) != ed25519.PublicKeySize ||
		bytes.Equal(trust.EntitlementIssuer, trust.ConsentIssuer) ||
		bytes.Equal(trust.EntitlementIssuer, make([]byte, ed25519.PublicKeySize)) || bytes.Equal(trust.ConsentIssuer, make([]byte, ed25519.PublicKeySize)) {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	nativeContext := engine.Context()
	if nativeContext == nil {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	instance := ownerNativeInstance{operators: engine.Operators, pipeline: engine.Pipeline, lifetime: nativeContext.Done()}
	if !instance.current(engine) || !instance.operators.Authorize(p.Writer, core.PermissionEngine) ||
		!instance.operators.Authorize(p.Viewer, core.PermissionRead) {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	trust.EntitlementIssuer = bytes.Clone(trust.EntitlementIssuer)
	trust.ConsentIssuer = bytes.Clone(trust.ConsentIssuer)
	now := p.Now().UTC()
	issued := ownerMS(now)
	bindingEnd := min(ownerMS(p.ExpiresAt), ownerMS(trust.ExpiresAt), ownerMS(now.Add(5*time.Minute)))
	deadline := min(bindingEnd, ownerMS(now.Add(ownerOfferAge)))
	if issued < 0 || deadline <= issued || bindingEnd > maxOwnerMillis {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	offer := OwnerOffer{Scope: p.Scope, Epoch: p.Epoch, Writer: p.Writer.ID, Viewer: p.Viewer.ID, IssuedMS: issued, ExpiresMS: deadline, BindingExpiresMS: bindingEnd}
	if _, err := rand.Read(offer.Nonce[:]); err != nil || offer.Nonce == ([32]byte{}) {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	if _, err := rand.Read(offer.LocalConsent[:]); err != nil || offer.LocalConsent == ([16]byte{}) {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || bytes.Equal(pub, trust.EntitlementIssuer) || bytes.Equal(pub, trust.ConsentIssuer) ||
		ctx.Err() != nil || !live(p.LocalLoss) || ownerMS(p.Now()) >= deadline || !instance.current(engine) {
		clear(key)
		return nil, OwnerOffer{}, ErrOwnerEnrollment
	}
	offer.DescriptorSPKI, offer.DescriptorKeyID = der, digest(der)
	state := &ownerEnrollmentState{engine: engine, instance: instance, plan: p, trust: trust, offer: offer, key: key}
	offer.DescriptorSPKI = bytes.Clone(der)
	return &OwnerEnrollment{state}, offer, nil
}

// Cancel disposes an unconsumed challenge; after completion the protected
// parent and the verified owner-session signal own ongoing invalidation.
func (e *OwnerEnrollment) Cancel() {
	if e == nil || e.state == nil {
		return
	}
	s := e.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used = true
	clear(s.key)
	s.key = nil
}

func (s *ownerEnrollmentState) take() ed25519.PrivateKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used {
		return nil
	}
	s.used = true
	key := s.key
	s.key = nil
	return key
}

// Complete is terminal even on failure. Verifies two separately pinned
// signatures and a current independently supplied owner-session witness;
// a browser, plan flag or local writer credential alone cannot substitute.
func (e *OwnerEnrollment) Complete(ctx context.Context, entitlement EntitlementProof, consent OwnerConsentProof,
	witness OwnerSessionWitness) (*Parent, WriterDescriptor, error) {
	if e == nil || e.state == nil {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	s := e.state
	key := s.take()
	defer clear(key)
	if len(key) != ed25519.PrivateKeySize || ctx == nil || ctx.Err() != nil || !live(s.plan.LocalLoss) ||
		!live(witness.Lost) || !s.instance.current(s.engine) {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	at := ownerMS(s.plan.Now())
	offer := s.offer
	if at < offer.IssuedMS || at >= offer.ExpiresMS ||
		!ownerProofWindow(offer, entitlement.IssuedMS, entitlement.ExpiresMS, at) ||
		!ownerProofWindow(offer, consent.IssuedMS, consent.ExpiresMS, at) ||
		entitlement.Subject == ([16]byte{}) || entitlement.Revision == ([16]byte{}) ||
		entitlement.Subject != consent.Subject || consent.Session == ([16]byte{}) || consent.Revision == ([16]byte{}) ||
		witness.Scope != offer.Scope || witness.Epoch != offer.Epoch || witness.Subject != consent.Subject ||
		witness.Session != consent.Session || witness.Revision != consent.Revision || ownerMS(witness.ExpiresAt) <= at {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	preimage := entitlementPreimage(offer, entitlement)
	if consent.EntitlementDigest != digest(preimage) || !ed25519.Verify(s.trust.EntitlementIssuer, preimage, entitlement.Signature[:]) ||
		!ed25519.Verify(s.trust.ConsentIssuer, ownerConsentPreimage(offer, consent), consent.Signature[:]) {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	p := s.plan
	// In the isolated pilot, all three named leases use one current owner
	// session, but the permissions and native grant IDs remain independent.
	p.ExpiresAt = time.UnixMilli(min(offer.BindingExpiresMS, ownerMS(witness.ExpiresAt), entitlement.ExpiresMS, consent.ExpiresMS)).UTC()
	for i := range p.Claims {
		p.Claims[i] = AccountClaim{Scope: p.Scope, Subject: consent.Subject, Session: consent.Session, Revision: consent.Revision,
			NamedOperator: p.Viewer.ID, Permission: Permission(i + 1), ExpiresAt: p.ExpiresAt}
	}
	p.Claims[0].NamedOperator = p.Writer.ID
	if !s.instance.current(s.engine) {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	broker := &verifiedOwnerBroker{offer: offer, witness: witness, claims: p.Claims, expires: p.ExpiresAt, now: p.Now}
	parent, err := New(ctx, s.engine, p, broker)
	if err != nil {
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	native := parent.state
	if !s.instance.current(s.engine) || native.engineOwner != s.engine ||
		native.registry != s.instance.operators || native.pipeline != s.instance.pipeline || native.engine != s.instance.lifetime {
		parent.Retire()
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	descriptor, ok := parent.signWriterDescriptor(ctx, offer, witness, key)
	if !ok || !s.instance.current(s.engine) {
		parent.Retire()
		return nil, WriterDescriptor{}, ErrOwnerEnrollment
	}
	return parent, descriptor, nil
}

// This broker is an immutable verified short lease. The protected launcher
// supplies the loss signal for this exact authenticated session and must
// close it on any authority change. No refresh or account lookups here.
type verifiedOwnerBroker struct {
	offer   OwnerOffer
	witness OwnerSessionWitness
	claims  [3]AccountClaim
	expires time.Time
	now     func() time.Time
}

func (b *verifiedOwnerBroker) Done() <-chan struct{} { return b.witness.Lost }
func (b *verifiedOwnerBroker) WithCurrent(ctx context.Context, want AccountClaim, mark func(AccountClaim) bool) bool {
	if ctx == nil || ctx.Err() != nil || mark == nil || want.Permission < FleetWrite || want.Permission > ProviderStatusRead ||
		!live(b.witness.Lost) || !b.now().Before(b.expires) {
		return false
	}
	claim := b.claims[want.Permission-1]
	return want == claim && mark(claim)
}
