package dashboardauthority

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type ownerFixtureProof struct {
	plan        Plan
	offer       OwnerOffer
	pending     *OwnerEnrollment
	entitlement EntitlementProof
	consent     OwnerConsentProof
	witness     OwnerSessionWitness
	loss        chan struct{}
}

func stagedOwnerFixture(t *testing.T, engine *core.Engine, plan Plan,
	changePlan func(*Plan), changeTrust func(*OwnerTrust)) (ownerFixtureProof, error) {
	t.Helper()
	plan.Claims = [3]AccountClaim{}
	if changePlan != nil {
		changePlan(&plan)
	}
	eSeed, oSeed := [ed25519.SeedSize]byte{18}, [ed25519.SeedSize]byte{29}
	eKey, oKey := ed25519.NewKeyFromSeed(eSeed[:]), ed25519.NewKeyFromSeed(oSeed[:])
	now := plan.Now()
	trust := OwnerTrust{eKey.Public().(ed25519.PublicKey), oKey.Public().(ed25519.PublicKey), now.Add(90 * time.Second)}
	if changeTrust != nil {
		changeTrust(&trust)
	}
	pending, offer, err := PrepareOwnerEnrollment(t.Context(), engine, plan, trust)
	if err != nil {
		return ownerFixtureProof{}, err
	}
	t.Cleanup(pending.Cancel)
	loss := make(chan struct{})
	rawOwner := OwnerSessionWitness{Scope: offer.Scope, Epoch: offer.Epoch, Subject: [16]byte{1},
		Session: [16]byte{2}, Revision: [16]byte{3}, ExpiresAt: now.Add(50 * time.Second), Lost: loss}
	entitlement := EntitlementProof{Subject: rawOwner.Subject, Revision: [16]byte{12}, IssuedMS: offer.IssuedMS, ExpiresMS: ownerMS(now.Add(55 * time.Second))}
	body := entitlementPreimage(offer, entitlement)
	copy(entitlement.Signature[:], ed25519.Sign(eKey, body))
	consent := OwnerConsentProof{Subject: rawOwner.Subject, Session: rawOwner.Session, Revision: rawOwner.Revision,
		EntitlementDigest: digest(body), IssuedMS: offer.IssuedMS, ExpiresMS: ownerMS(now.Add(time.Minute))}
	copy(consent.Signature[:], ed25519.Sign(oKey, ownerConsentPreimage(offer, consent)))
	return ownerFixtureProof{plan, offer, pending, entitlement, consent, rawOwner, loss}, nil
}

func TestDashboardOwnerEnrollmentVerifiedBrokerAndWriterDescriptor(t *testing.T) {
	e, plan, _ := parentFixture(t)
	part, err := stagedOwnerFixture(t, e, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, descriptor, err := part.pending.Complete(t.Context(), part.entitlement, part.consent, part.witness)
	if err != nil || p == nil {
		t.Fatal("independently signed owner approval did not establish the local broker")
	}
	t.Cleanup(p.Retire)
	ctx := t.Context()
	asOf := time.UnixMilli(descriptor.StartsMS)
	if !VerifyWriterDescriptor(descriptor, part.offer, part.witness, asOf) ||
		VerifyWriterDescriptor(descriptor, part.offer, part.witness, time.UnixMilli(descriptor.ExpiresMS)) ||
		VerifyWriterDescriptor(descriptor, part.offer, part.witness, asOf.Add(-time.Millisecond)) ||
		descriptor.WriterKeyID == descriptor.DescriptorKeyID ||
		descriptor.ExpiresMS != ownerMS(part.witness.ExpiresAt) ||
		descriptor.Binding != p.Lease(FleetWrite).Binding().FleetBinding() ||
		descriptor.Grant == p.Lease(FleetRead).Binding().GrantHex() ||
		descriptor.Grant == p.Lease(ProviderStatusRead).Binding().GrantHex() {
		t.Fatal("bootstrap was not confined to the native writer, pinned exact scope and earliest expiry")
	}
	pin, ok := p.CurrentOwnerWriterPin(ctx)
	if !ok || !VerifyPinnedWriterDescriptor(descriptor, part.offer, part.witness, pin, asOf) {
		t.Fatal("live protected parent did not independently pin the signed descriptor")
	}
	different := pin
	different.Authority = descriptor.Binding
	if VerifyPinnedWriterDescriptor(descriptor, part.offer, part.witness, different, asOf) ||
		!VerifyWriterDescriptor(descriptor, part.offer, part.witness, asOf) {
		t.Fatal("a valid signature was enough to replace the independent authority pin")
	}
	encoded, _ := json.Marshal(descriptor)
	if decoded, ok := DecodeWriterDescriptor(encoded); !ok || decoded != descriptor {
		t.Fatal("descriptor wire is not its canonical signed shape")
	}
	for _, invalid := range [][]byte{
		append(bytes.Clone(encoded), ' '),
		append(append(bytes.Clone(encoded[:len(encoded)-1]), []byte(",\"tenant\":\"another\"")...), '}'),
		bytes.Replace(encoded, []byte("\"tenant\""), []byte("\"Tenant\""), 1),
		append(make([]byte, 2048), encoded...),
	} {
		if _, ok := DecodeWriterDescriptor(invalid); ok {
			t.Fatal("ambiguous descriptor envelope accepted")
		}
	}
	for _, hidden := range []string{
		p.Lease(FleetRead).Binding().GrantHex(), p.Lease(ProviderStatusRead).Binding().GrantHex(),
		hex.EncodeToString(part.witness.Subject[:]), hex.EncodeToString(part.witness.Session[:]), hex.EncodeToString(part.witness.Revision[:]),
		hex.EncodeToString(part.offer.LocalConsent[:]),
	} {
		if bytes.Contains(encoded, []byte(hidden)) {
			t.Fatal("native read capability or raw owner metadata crossed bootstrap")
		}
	}
	for _, edit := range []func(*WriterDescriptor){
		func(x *WriterDescriptor) { x.Epoch++ }, func(x *WriterDescriptor) { x.Authority = x.Binding },
		func(x *WriterDescriptor) { x.Viewer = x.Writer }, func(x *WriterDescriptor) { x.ExpiresMS-- },
		func(x *WriterDescriptor) { x.DescriptorKeyID = x.WriterKeyID }, func(x *WriterDescriptor) { x.Nonce = x.Authority },
	} {
		modified := descriptor
		edit(&modified)
		if VerifyWriterDescriptor(modified, part.offer, part.witness, asOf) {
			t.Fatal("unsigned descriptor mutation accepted")
		}
	}
	other := part.offer
	other.DescriptorSPKI = bytes.Repeat([]byte{7}, 44)
	if VerifyWriterDescriptor(descriptor, other, part.witness, asOf) {
		t.Fatal("self-declared descriptor pin could replace paired trust")
	}
	copyHandle := *part.pending
	if q, _, err := copyHandle.Complete(ctx, part.entitlement, part.consent, part.witness); q != nil || !errors.Is(err, ErrOwnerEnrollment) {
		t.Fatal("consumed challenge replayed through an alias")
	}
	for _, purpose := range []Permission{FleetRead, ProviderStatusRead} {
		if !p.Lease(purpose).WithReadDataset(ctx, purpose, func(r ReadDataset) bool {
			return r.Dataset.WriterGrant == descriptor.Grant && r.NamedOperator == descriptor.Viewer && r.Permission == purpose
		}) {
			t.Fatal("verified broker did not enforce independent purpose/locator")
		}
	}
	close(part.loss)
	if pin, ok := p.CurrentOwnerWriterPin(ctx); ok || pin != (WriterAuthorityPin{}) {
		t.Fatal("lost session could supply an independent owner authority pin")
	}
	if p.Lease(FleetRead).WithReadDataset(ctx, FleetRead, func(ReadDataset) bool { return true }) ||
		VerifyWriterDescriptor(descriptor, part.offer, part.witness, asOf) {
		t.Fatal("retired owner session continued to authorize a read or install")
	}
	if _, _, ok := p.Lease(FleetWrite).PublicWriter(ctx); ok {
		t.Fatal("lost owner session left new writer admission available")
	}
}

func TestDashboardOwnerEnrollmentRejectsIndependentProofAndScopeFailures(t *testing.T) {
	e, plan, _ := parentFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*ownerFixtureProof)
	}{
		{"only entitlement", func(p *ownerFixtureProof) { p.consent = OwnerConsentProof{} }},
		{"only owner consent", func(p *ownerFixtureProof) { p.entitlement = EntitlementProof{} }},
		{"swapped issuer purpose", func(p *ownerFixtureProof) { p.consent.Signature = p.entitlement.Signature }},
		{"signer asserts a different subject", func(p *ownerFixtureProof) { p.entitlement.Subject = [16]byte{14} }},
		{"owner session revision changed", func(p *ownerFixtureProof) { p.witness.Revision = [16]byte{14} }},
		{"different native engine incarnation", func(p *ownerFixtureProof) { p.witness.Scope.Incarnation = [16]byte{14} }},
		{"expired witness", func(p *ownerFixtureProof) { p.witness.ExpiresAt = p.plan.Now() }},
		{"owner session closed", func(p *ownerFixtureProof) { close(p.loss) }},
		{"cancelled challenge", func(p *ownerFixtureProof) { p.pending.Cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := stagedOwnerFixture(t, e, plan, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(&f)
			if p, d, err := f.pending.Complete(t.Context(), f.entitlement, f.consent, f.witness); p != nil ||
				d != (WriterDescriptor{}) || !errors.Is(err, ErrOwnerEnrollment) {
				t.Fatal("invalid individual proof produced a writer descriptor")
			}
		})
	}
	if p, err := stagedOwnerFixture(t, e, plan, func(p *Plan) { p.LocalApproved = false }, nil); p.pending != nil || !errors.Is(err, ErrOwnerEnrollment) {
		t.Fatal("external proofs could bypass independent local approval")
	}
	if p, err := stagedOwnerFixture(t, e, plan, nil, func(p *OwnerTrust) { p.ConsentIssuer = p.EntitlementIssuer }); p.pending != nil || !errors.Is(err, ErrOwnerEnrollment) {
		t.Fatal("one issuer key could authorize both independent functions")
	}
}

func TestDashboardOwnerEnrollmentProofCannotBindAnotherChallenge(t *testing.T) {
	e, plan, _ := parentFixture(t)
	original, err := stagedOwnerFixture(t, e, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := stagedOwnerFixture(t, e, plan, nil, nil)
	if err != nil || next.offer.Nonce == original.offer.Nonce {
		t.Fatal("fresh challenge failed")
	}
	if p, d, err := next.pending.Complete(t.Context(), original.entitlement, original.consent, next.witness); p != nil ||
		d != (WriterDescriptor{}) || !errors.Is(err, ErrOwnerEnrollment) {
		t.Fatal("previous signed proofs authorized a different installation challenge")
	}
	if p, _, err := next.pending.Complete(t.Context(), next.entitlement, next.consent, next.witness); p != nil || !errors.Is(err, ErrOwnerEnrollment) {
		t.Fatal("failed admission could recycle a terminal challenge")
	}
}

func TestDashboardOwnerEnrollmentGenericBrokerCannotPinWriterAuthority(t *testing.T) {
	e, plan, fixture := parentFixture(t)
	p, err := New(t.Context(), e, plan, fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Retire)
	if pin, ok := p.CurrentOwnerWriterPin(t.Context()); ok || pin != (WriterAuthorityPin{}) {
		t.Fatal("a generic parent bypassed the separately signed owner broker")
	}
}

func TestDashboardOwnerEnrollmentPinsPreparedEngineIdentity(t *testing.T) {
	for _, mode := range []string{"unchanged", "pipeline-replaced", "pipeline-changed-during-proof", "pipeline-absent-at-prepare"} {
		t.Run(mode, func(t *testing.T) {
			e, plan, _ := parentFixture(t)
			original := e.Pipeline
			replacement := core.NewAlertPipeline(e.Logger, 4)
			replaceDuringProof := false
			now := plan.Now
			plan.Now = func() time.Time {
				if replaceDuringProof {
					e.Pipeline = replacement
				}
				return now()
			}
			if mode == "pipeline-absent-at-prepare" {
				e.Pipeline = nil
			}
			t.Cleanup(func() { e.Pipeline = original })
			f, err := stagedOwnerFixture(t, e, plan, nil, nil)
			if mode == "pipeline-absent-at-prepare" {
				if !errors.Is(err, ErrOwnerEnrollment) || f.pending != nil {
					t.Fatal("missing owned pipeline must not issue an enrollment offer")
				}
				return
			}
			if err != nil || f.pending == nil {
				t.Fatal("fixture did not prepare an ordinary signed challenge")
			}
			if mode == "pipeline-replaced" {
				e.Pipeline = replacement
			}
			replaceDuringProof = mode == "pipeline-changed-during-proof"
			parent, descriptor, err := f.pending.Complete(t.Context(), f.entitlement, f.consent, f.witness)
			if parent != nil {
				t.Cleanup(parent.Retire)
			}
			if mode == "unchanged" {
				if err != nil || parent == nil || !parent.Lease(FleetWrite).EngineMatches(e) ||
					descriptor.Binding != parent.Lease(FleetWrite).Binding().FleetBinding() {
					t.Fatal("valid original engine no longer accepts its exact proof")
				}
				return
			}
			if !errors.Is(err, ErrOwnerEnrollment) || parent != nil || descriptor != (WriterDescriptor{}) {
				t.Fatal("proof must not attach a replacement native engine pipeline")
			}
			replaceDuringProof = false
			e.Pipeline = original
			if again, d, err := f.pending.Complete(t.Context(), f.entitlement, f.consent, f.witness); again != nil ||
				d != (WriterDescriptor{}) || !errors.Is(err, ErrOwnerEnrollment) {
				if again != nil {
					again.Retire()
				}
				t.Fatal("restore must not rearm an attempted old offer")
			}
		})
	}
}
