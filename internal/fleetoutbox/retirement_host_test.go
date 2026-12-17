package fleetoutbox

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

// Only fixture issuers and temporary local registry, no service or live key.
// Recreate the public signed preimages separately from the verifier.
func protectedRetirementParentFixture(t *testing.T, clock time.Time) (*dashboardauthority.Parent, chan struct{}) {
	t.Helper()
	engine, writer := fleetIsolatedEngine(t) // Does not Start, no listener.
	viewer, _, err := engine.Operators.Enroll(core.OperatorSpec{ID: "fixture-viewer", Role: "viewer", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal("disposable viewer registry")
	}
	es, os := [32]byte{25}, [32]byte{26}
	ent, owner := ed25519.NewKeyFromSeed(es[:]), ed25519.NewKeyFromSeed(os[:])
	scope := dashboardauthority.Scope{Tenant: strings.Repeat("a", 64), Instance: strings.Repeat("b", 64), Incarnation: [16]byte{6}}
	plan := dashboardauthority.Plan{Scope: scope, Epoch: 7, LocalApproved: true, LocalLoss: make(chan struct{}), Writer: writer,
		Viewer: viewer, Now: func() time.Time { return clock }, ExpiresAt: clock.Add(time.Minute)}
	enrollment, offer, err := dashboardauthority.PrepareOwnerEnrollment(t.Context(), engine, plan, dashboardauthority.OwnerTrust{
		EntitlementIssuer: ent.Public().(ed25519.PublicKey), ConsentIssuer: owner.Public().(ed25519.PublicKey), ExpiresAt: clock.Add(time.Minute)})
	if err != nil {
		t.Fatal("prepare isolated protected enrollment")
	}
	t.Cleanup(enrollment.Cancel)
	lost := make(chan struct{})
	witness := dashboardauthority.OwnerSessionWitness{Scope: scope, Epoch: offer.Epoch, Subject: [16]byte{1},
		Session: [16]byte{2}, Revision: [16]byte{3}, ExpiresAt: clock.Add(50 * time.Second), Lost: lost}
	toHex := func(v [16]byte) string { return hex.EncodeToString(v[:]) }
	e := dashboardauthority.EntitlementProof{Subject: witness.Subject, Revision: [16]byte{4}, IssuedMS: offer.IssuedMS, ExpiresMS: clock.Add(55 * time.Second).UnixMilli()}
	eBody, _ := json.Marshal([]any{"1sec-local-entitlement-v1", hex.EncodeToString(offer.Nonce[:]), scope.Tenant, scope.Instance,
		toHex(scope.Incarnation), offer.Epoch, toHex(e.Subject), toHex(e.Revision), "enterprise-active", e.IssuedMS, e.ExpiresMS})
	copy(e.Signature[:], ed25519.Sign(ent, eBody))
	c := dashboardauthority.OwnerConsentProof{Subject: witness.Subject, Session: witness.Session, Revision: witness.Revision,
		EntitlementDigest: digestHex(eBody), IssuedMS: offer.IssuedMS, ExpiresMS: clock.Add(time.Minute).UnixMilli()}
	cBody, _ := json.Marshal([]any{"1sec-local-owner-consent-v1", hex.EncodeToString(offer.Nonce[:]), scope.Tenant, scope.Instance,
		toHex(scope.Incarnation), offer.Epoch, toHex(c.Subject), toHex(c.Session), toHex(c.Revision), toHex(offer.LocalConsent),
		offer.Writer, offer.Viewer, offer.DescriptorKeyID, c.EntitlementDigest, [3]int{1, 2, 3}, "owner-approved-private-sync", c.IssuedMS, c.ExpiresMS})
	copy(c.Signature[:], ed25519.Sign(owner, cBody))
	parent, _, err := enrollment.Complete(t.Context(), e, c, witness)
	if err != nil || parent == nil {
		t.Fatal("establish fixture protected parent")
	}
	t.Cleanup(parent.Retire)
	return parent, lost
}

func TestProtectedFleetRetirementHostDurableConsume(t *testing.T) {
	for _, mode := range []string{"exact", "lost-owner-at-marker"} {
		t.Run(mode, func(t *testing.T) {
			f := newRetirementFixture()
			f.start = time.Now().UTC().Truncate(time.Millisecond)
			f.now = f.start
			parent, lost := protectedRetirementParentFixture(t, f.start)
			ctx := t.Context()
			basis, ok := parent.CaptureFleetRetirementBasis(ctx)
			if !ok {
				t.Fatal("live original native owner basis not captured")
			}
			f.pin, ok = parent.CurrentOwnerWriterPin(ctx)
			if !ok {
				t.Fatal("exact writer pin not available")
			}
			w := uint64(0)
			p := f.pending(&w)
			if p == nil {
				t.Fatal("expected exact original retirement intent")
			}
			intent := retirementIntentFor(p)
			dir := newRetirementJournalFixture(t, f.request+".fleet-retirement", retirementPendingBytes(intent))
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal("open private disposable journal root")
			}
			defer func() { _ = root.Close() }()
			j := retirementJournal{root: root}
			proof := signRetirementFixture(t, f.reply(t, w), f.fixture, "1sec-local-revoke-v1")
			canonicalDigest := sha256.Sum256(proof)
			var ordered map[string]json.RawMessage
			if json.Unmarshal(proof, &ordered) != nil {
				t.Fatal("fixture object did not decode")
			}
			reordered, err := json.Marshal(ordered)
			if err != nil {
				t.Fatal("fixture object did not reorder")
			}
			proof = append([]byte(" "), reordered...)
			if canonicalDigest == sha256.Sum256(proof) {
				t.Fatal("fixture must not send canonical file bytes")
			}
			auth := fixtureOwnedRetirement(intent) // Separately scoped fixture retirement decision.
			if _, ok := j.verifyForRetiredParent(ctx, basis, f.pin, p, proof, auth); ok {
				t.Fatal("still-live writer could confirm remote retirement")
			}
			parent.Retire() // Only the disposable in-process parent.
			if _, ok := parent.CurrentOwnerWriterPin(ctx); ok {
				t.Fatal("closed writer reopened")
			}
			if _, ok := parent.CaptureFleetRetirementBasis(ctx); ok {
				t.Fatal("closure minted original provenance")
			}
			for _, role := range []dashboardauthority.Permission{dashboardauthority.FleetWrite, dashboardauthority.FleetRead, dashboardauthority.ProviderStatusRead} {
				if parent.Lease(role).WithNative(ctx, role, func(dashboardauthority.Binding) bool { return true }) {
					t.Fatal("retired owner proof reactivated a data lease")
				}
			}
			if _, ok := j.verifyForRetiredParent(ctx, basis, f.pin, p, proof, nil); ok {
				t.Fatal("original owner continuity substituted for independent retirement permission")
			}
			wrong := f.pin
			prefix := byte('0')
			if wrong.Nonce[0] == prefix {
				prefix = '1'
			}
			wrong.Nonce = string(prefix) + wrong.Nonce[1:]
			if _, ok := j.verifyForRetiredParent(ctx, basis, wrong, p, proof, auth); ok {
				t.Fatal("wrong native provenance accepted")
			}
			differentHex := func(s string) string {
				if s[0] == '0' {
					return "1" + s[1:]
				}
				return "0" + s[1:]
			}
			// Keep receipt A/B/epoch and the approved mark identical. The exact
			// original local pin must still reject a substituted pending intent.
			for i, change := range []func(*dashboardauthority.WriterAuthorityPin){
				func(p *dashboardauthority.WriterAuthorityPin) { p.OwnerSession = differentHex(p.OwnerSession) },
				func(p *dashboardauthority.WriterAuthorityPin) { p.Nonce = differentHex(p.Nonce) },
				func(p *dashboardauthority.WriterAuthorityPin) { p.StartsMS-- },
				func(p *dashboardauthority.WriterAuthorityPin) { p.ExpiresMS++ },
				func(p *dashboardauthority.WriterAuthorityPin) { p.WriterKeyID = differentHex(p.WriterKeyID) },
				func(p *dashboardauthority.WriterAuthorityPin) { p.DescriptorKeyID = differentHex(p.DescriptorKeyID) },
			} {
				original := f.pin
				change(&f.pin)
				modified := f.pending(&w)
				f.pin = original
				if modified == nil {
					t.Fatalf("altered original pin control %d did not reach the intended guard", i)
				}
				if _, ok := j.verifyForRetiredParent(ctx, basis, original, modified, proof, auth); ok {
					t.Fatalf("authentic receiver receipt accepted altered original pin %d", i)
				}
			}
			if j.read(ctx, intent, auth).phase != retirementJournalPending {
				t.Fatal("altered pin touched the exact original record")
			}
			if mode == "lost-owner-at-marker" {
				retiring := func(_ context.Context, _ retirementJournalIntent, mark func(retirementJournalIntent) bool) bool {
					close(lost)
					return mark(intent)
				}
				if _, ok := j.verifyForRetiredParent(ctx, basis, f.pin, p, proof, retiring); ok {
					t.Fatal("withdrawn original owner emitted confirmation")
				}
				if j.read(ctx, intent, auth).phase != retirementJournalPending {
					t.Fatal("pre-mark owner loss changed durable pending record")
				}
				return
			}
			if got, ok := j.verifyForRetiredParent(ctx, basis, f.pin, p, proof, auth); !ok || got.target != intent.target {
				t.Fatal("exact closed original and independent fixture retirement did not commit")
			}
			if err := root.Close(); err != nil {
				t.Fatal("close fixture journal owner")
			}
			root, err = os.OpenRoot(dir)
			if err != nil {
				t.Fatal("reopen fixture journal owner")
			}
			reopened := retirementJournal{root: root}
			if got := reopened.read(ctx, intent, auth); got != (retirementStoredProof{retirementJournalConfirmed, canonicalDigest}) {
				t.Fatal("historical original receipt missing at reopen")
			}
			if _, ok := reopened.verifyForRetiredParent(ctx, basis, f.pin, f.pending(&w), proof, auth); ok {
				t.Fatal("reopen confirmed an exact receipt twice")
			}
		})
	}
}

func TestProtectedFleetRetirementHostRequiresOneFinalLocalMark(t *testing.T) {
	for _, mode := range []string{"skipped", "duplicated"} {
		t.Run(mode, func(t *testing.T) {
			f := newRetirementFixture()
			w := uint64(8)
			p := f.pending(&w)
			intent := retirementIntentFor(p)
			dir := newRetirementJournalFixture(t, f.request+".fleet-retirement", retirementPendingBytes(intent))
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal("open private disposable journal")
			}
			defer root.Close()
			j := retirementJournal{root: root}
			current := fixtureOwnedRetirement(intent)
			proof := signRetirementFixture(t, f.reply(t, w), f.fixture, "1sec-local-revoke-v1")
			if _, ok := j.verifyAtLocalMark(t.Context(), p, proof, current, func(mark func() bool) bool {
				if mode == "duplicated" {
					_ = mark()
					_ = mark()
				}
				return true
			}); ok || j.read(t.Context(), intent, current).phase != retirementJournalPending {
				t.Fatal("invalid local mark produced or persisted terminal proof")
			}
		})
	}
}
