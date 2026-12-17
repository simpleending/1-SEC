package identity_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/prevention/identity"
)

func localRef(ch string) string { return strings.Repeat(ch, 32) }

// A test-only relying app uses the installed caller at its actual credential
// and protected-operation boundaries; the app never gets the raw Adapter.
type relyingApp struct {
	caller identity.RelyingCaller
	writes map[identity.Scope]int
}

func (a *relyingApp) login(ctx context.Context, primary, risk identity.Signed) identity.Issuance {
	return a.caller.Begin(ctx, primary, risk)
}

func (a *relyingApp) protected(ctx context.Context, sc identity.Scope, c identity.Credentials) error {
	return a.caller.WithSensitiveAccess(ctx, sc, c.SessionID, c.Access, func() error {
		a.writes[sc]++
		return nil
	})
}

type relyingFixture struct {
	host           *identity.RelyingService
	app            relyingApp
	revoker        identity.RelyingCaller
	identitySigner ed25519.PrivateKey
	riskSigner     ed25519.PrivateKey
	affected, peer identity.Scope
}

func newRelyingFixture(t *testing.T, mode identity.Mode) *relyingFixture {
	t.Helper()
	f := &relyingFixture{
		identitySigner: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)),
		riskSigner:     ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", ed25519.SeedSize))),
		affected:       identity.Scope{InstanceID: localRef("1"), GrantID: localRef("2"), SubjectID: localRef("3")},
		peer:           identity.Scope{InstanceID: localRef("1"), GrantID: localRef("2"), SubjectID: localRef("4")},
	}
	deadline := time.Now().Add(time.Minute)
	host, app, responder, err := identity.NewRelyingService(identity.Config{
		InstanceID: f.affected.InstanceID, GrantID: f.affected.GrantID, Mode: mode,
		IdentityAuthority: f.identitySigner.Public().(ed25519.PublicKey),
		RiskAuthority:     f.riskSigner.Public().(ed25519.PublicKey),
	}, identity.RelyingEnrollment{CallerID: localRef("8"), ExpiresAt: deadline},
		identity.RelyingEnrollment{CallerID: localRef("9"), ExpiresAt: deadline})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Retire)
	f.host, f.app, f.revoker = host, relyingApp{caller: app, writes: make(map[identity.Scope]int)}, responder
	return f
}

func (f *relyingFixture) sign(k identity.Kind, sc identity.Scope, target, id, challenge string) identity.Signed {
	e := identity.Evidence{Kind: k, Scope: sc, Epoch: f.host.Epoch(), ID: id, Target: target,
		Challenge: challenge, ObservedMS: time.Now().UnixMilli()}
	key := f.riskSigner
	if k == identity.PrimaryVerified || k == identity.ChallengePassed {
		key = f.identitySigner
	}
	s := identity.Signed{Evidence: e}
	copy(s.Signature[:], ed25519.Sign(key, identity.SigningBytes(e)))
	return s
}

func (f *relyingFixture) issue(t *testing.T, ctx context.Context, sc identity.Scope, attempt string) identity.Credentials {
	t.Helper()
	got := f.app.login(ctx, f.sign(identity.PrimaryVerified, sc, attempt, localRef("5"), ""),
		f.sign(identity.RiskClear, sc, attempt, localRef("6"), ""))
	if got.Receipt.Outcome != "issued" || got.Session.Access == "" || got.Session.Refresh == "" ||
		!f.app.caller.Access(ctx, sc, got.Session.SessionID, got.Session.Access) {
		t.Fatalf("known-good local issuance did not read back: %s", got.Receipt.Reason)
	}
	return got.Session
}

func TestIdentityRelyingServiceChallengeAndExactFamilyRevocation(t *testing.T) {
	ctx := context.Background()
	f := newRelyingFixture(t, identity.Enforce)
	peer := f.issue(t, ctx, f.peer, localRef("a"))
	sibling := f.issue(t, ctx, f.affected, localRef("b"))
	attempt := localRef("c")
	primary := f.sign(identity.PrimaryVerified, f.affected, attempt, localRef("5"), "")
	risk := f.sign(identity.RiskNeedsStepUp, f.affected, attempt, localRef("6"), "")

	start := time.Now()
	blocked := f.app.login(ctx, primary, risk)
	if blocked.Receipt.Outcome != "withheld" || blocked.Challenge == "" || blocked.Session != (identity.Credentials{}) ||
		f.app.caller.Access(ctx, f.affected, blocked.Session.SessionID, blocked.Session.Access) {
		t.Fatal("first issue was not held without credentials")
	}
	t.Logf("local app pre-issuance decision and readback: %s (one fixture)", time.Since(start))
	wrong := f.sign(identity.ChallengePassed, f.peer, attempt, localRef("7"), blocked.Challenge)
	if got := f.app.caller.Complete(ctx, wrong); got.Session != (identity.Credentials{}) {
		t.Fatal("another subject's signed challenge produced a session")
	}
	proof := f.sign(identity.ChallengePassed, f.affected, attempt, localRef("7"), blocked.Challenge)
	issued := f.app.caller.Complete(ctx, proof)
	old := issued.Session
	if issued.Receipt.Reason != "challenge_verified" || old.Access == "" || old.Refresh == "" ||
		f.app.protected(ctx, f.affected, old) != nil ||
		f.app.caller.Complete(ctx, proof).Session != (identity.Credentials{}) {
		t.Fatal("exact challenge did not yield one usable session")
	}
	current, err := f.app.caller.Refresh(ctx, f.affected, old.SessionID, old.Refresh)
	if err != nil || current.SessionID != old.SessionID || current.Access == old.Access || current.Refresh == old.Refresh ||
		!f.app.caller.Access(ctx, f.affected, current.SessionID, current.Access) {
		t.Fatal("normal exact-family rotation was not observed")
	}

	signal := f.sign(identity.SessionCompromised, f.affected, current.SessionID, localRef("d"), "")
	start = time.Now()
	r := f.revoker.RevokeCompromised(ctx, signal)
	if r.Outcome != "committed" || r.Reason != "session_family_revoked" || r.InstanceID != f.affected.InstanceID ||
		r.GrantID != f.affected.GrantID || r.AlertID != signal.Evidence.ID || len(r.ActionID) != 32 {
		t.Fatal("the response caller did not return the exact local effect binding")
	}
	for _, pair := range []identity.Credentials{old, current} {
		next, err := f.app.caller.Refresh(ctx, f.affected, pair.SessionID, pair.Refresh)
		if f.app.caller.Access(ctx, f.affected, pair.SessionID, pair.Access) ||
			next != (identity.Credentials{}) || !errors.Is(err, identity.ErrDenied) ||
			!errors.Is(f.app.protected(ctx, f.affected, pair), identity.ErrDenied) {
			t.Fatal("one of the exact family's access, refresh, or protected consumers stayed open")
		}
	}
	if f.app.writes[f.affected] != 1 {
		t.Fatal("a subsequent affected commit reached the application")
	}
	t.Logf("one scoped signal to local access/refresh/protected readback: %s (one fixture)", time.Since(start))
	if f.app.protected(ctx, f.peer, peer) != nil || f.app.writes[f.peer] != 1 ||
		!f.app.caller.Access(ctx, f.affected, sibling.SessionID, sibling.Access) {
		t.Fatal("response changed an unrelated session family")
	}
	if next, err := f.app.caller.Refresh(ctx, f.peer, peer.SessionID, peer.Refresh); err != nil || next.Access == "" {
		t.Fatal("peer control could not refresh")
	}
	other := f.sign(identity.SessionCompromised, f.affected, current.SessionID, localRef("e"), "")
	noEffect := f.revoker.RevokeCompromised(ctx, other)
	if f.revoker.RevokeCompromised(ctx, signal) != r || noEffect.Outcome != "no_effect" ||
		noEffect.AlertID != other.Evidence.ID || noEffect.ActionID != "" {
		t.Fatal("finding replay or distinct no-new-effect receipt was misattributed")
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(b, &fields); err != nil || len(fields) != 6 || fields["instance_id"] != r.InstanceID ||
		fields["grant_id"] != r.GrantID || fields["alert_id"] != r.AlertID || fields["action_id"] != r.ActionID ||
		fields["outcome"] != "committed" || fields["reason"] != "session_family_revoked" {
		t.Fatal("local receipt exported more than its fixed fields")
	}
	t.Logf("synthetic effect binding: %s", b)
}

func TestIdentityRelyingServiceCallerAndBootClaimsAreNotAuthority(t *testing.T) {
	ctx := context.Background()
	f := newRelyingFixture(t, identity.Enforce)
	active := f.issue(t, ctx, f.affected, localRef("a"))
	primary := f.sign(identity.PrimaryVerified, f.affected, localRef("b"), localRef("5"), "")
	risk := f.sign(identity.RiskClear, f.affected, localRef("b"), localRef("6"), "")
	revoke := f.sign(identity.SessionCompromised, f.affected, active.SessionID, localRef("d"), "")
	var untrusted identity.RelyingCaller
	claims, _ := json.Marshal(map[string]string{"CallerID": localRef("9"), "Role": "response",
		"InstanceID": f.affected.InstanceID, "GrantID": f.affected.GrantID, "Epoch": f.host.Epoch()})
	//lint:ignore SA9005 The regression intentionally decodes JSON into an opaque caller to prove it cannot grant authority.
	if err := json.Unmarshal(claims, &untrusted); err != nil {
		t.Fatal(err)
	}
	if untrusted.RevokeCompromised(ctx, revoke).Outcome != "denied" ||
		untrusted.Begin(ctx, primary, risk).Session != (identity.Credentials{}) ||
		f.app.caller.RevokeCompromised(ctx, revoke).Outcome != "denied" ||
		f.revoker.Begin(ctx, primary, risk).Session != (identity.Credentials{}) ||
		f.revoker.Access(ctx, f.affected, active.SessionID, active.Access) ||
		!f.app.caller.Access(ctx, f.affected, active.SessionID, active.Access) {
		t.Fatal("an untrusted claim or wrong role exercised a credential or effect")
	}
	otherBoot := newRelyingFixture(t, identity.Enforce)
	if otherBoot.host.Epoch() == f.host.Epoch() ||
		otherBoot.app.login(ctx, primary, risk).Session != (identity.Credentials{}) ||
		otherBoot.app.caller.Access(ctx, f.affected, active.SessionID, active.Access) ||
		otherBoot.revoker.RevokeCompromised(ctx, revoke).Outcome == "committed" {
		t.Fatal("equal configured scope and signers revived an old boot's authority")
	}
	otherBoot.issue(t, ctx, f.affected, localRef("b"))
}

func TestIdentityRelyingServiceWithdrawsOnlyExactCallerAndRetiresAliases(t *testing.T) {
	ctx := context.Background()
	f := newRelyingFixture(t, identity.Enforce)
	active := f.issue(t, ctx, f.affected, localRef("a"))
	appAlias, riskAlias, ownerAlias := f.app.caller, f.revoker, *f.host
	signal := f.sign(identity.SessionCompromised, f.affected, active.SessionID, localRef("d"), "")
	if f.host.WithdrawCaller(f.affected.SubjectID) || !f.host.WithdrawCaller(localRef("9")) ||
		ownerAlias.WithdrawCaller(localRef("9")) ||
		riskAlias.RevokeCompromised(ctx, signal).Outcome != "denied" ||
		!appAlias.Access(ctx, f.affected, active.SessionID, active.Access) {
		t.Fatal("caller withdrawal crossed roles or a copied caller retained revocation authority")
	}
	ownerAlias.Retire()
	if appAlias.Access(ctx, f.affected, active.SessionID, active.Access) || f.host.Epoch() != "" {
		t.Fatal("a retired owner or copied caller remained usable")
	}
	if next, err := appAlias.Refresh(ctx, f.affected, active.SessionID, active.Refresh); err == nil ||
		next != (identity.Credentials{}) {
		t.Fatal("retired app refreshed")
	}
}

func TestIdentityRelyingServiceKeepsNormalOffAndDryRunPaths(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []identity.Mode{identity.Off, identity.DryRun} {
		f := newRelyingFixture(t, mode)
		attempt := localRef("a")
		r := f.app.login(ctx, f.sign(identity.PrimaryVerified, f.affected, attempt, localRef("5"), ""),
			f.sign(identity.RiskNeedsStepUp, f.affected, attempt, localRef("6"), ""))
		expected := "issued"
		if mode == identity.DryRun {
			expected = "dry_run"
		}
		if r.Receipt.Outcome != expected || r.Challenge != "" || r.Session.Access == "" ||
			f.revoker.RevokeCompromised(ctx, f.sign(identity.SessionCompromised, f.affected,
				r.Session.SessionID, localRef("d"), "")).Outcome == "committed" ||
			f.app.protected(ctx, f.affected, r.Session) != nil {
			t.Fatal("the local relying hook changed normal issuance or committed an off/dry-run effect")
		}
		if b, err := json.Marshal(r); err != nil || strings.Contains(string(b), r.Session.Access) ||
			strings.Contains(string(b), r.Session.Refresh) || strings.Contains(string(b), r.Session.SessionID) {
			t.Fatal("the normal issuance audit serialized session material")
		}
	}
}

func TestIdentityRelyingServiceNoEffectFromStaleScopeOrCanceledCall(t *testing.T) {
	ctx := context.Background()
	f := newRelyingFixture(t, identity.Enforce)
	active := f.issue(t, ctx, f.affected, localRef("a"))
	signal := f.sign(identity.SessionCompromised, f.affected, active.SessionID, localRef("d"), "")
	primary := f.sign(identity.PrimaryVerified, f.affected, localRef("b"), localRef("5"), "")
	risk := f.sign(identity.RiskClear, f.affected, localRef("b"), localRef("6"), "")

	stale := signal
	stale.Evidence.ObservedMS -= 31_000
	copy(stale.Signature[:], ed25519.Sign(f.riskSigner, identity.SigningBytes(stale.Evidence)))
	unenrolled := signal
	unenrolled.Evidence.Scope.GrantID = localRef("e")
	copy(unenrolled.Signature[:], ed25519.Sign(f.riskSigner, identity.SigningBytes(unenrolled.Evidence)))
	wrongAuthority := signal
	copy(wrongAuthority.Signature[:], ed25519.Sign(f.identitySigner, identity.SigningBytes(wrongAuthority.Evidence)))
	for _, finding := range []identity.Signed{stale, unenrolled, wrongAuthority} {
		if r := f.revoker.RevokeCompromised(ctx, finding); r.Outcome != "denied" || r.ActionID != "" {
			t.Fatal("an unmatched, stale or wrong-authority finding claimed a local effect")
		}
	}
	aborted, cancel := context.WithCancel(ctx)
	cancel()
	if r := f.revoker.RevokeCompromised(aborted, signal); r.Outcome != "unavailable" || r.ActionID != "" {
		t.Fatal("a canceled response call claimed a local effect")
	}
	if r := f.app.login(aborted, primary, risk); r.Receipt.Outcome != "unavailable" || r.Session != (identity.Credentials{}) {
		t.Fatal("a canceled app call appeared to issue")
	}
	if err := f.app.protected(aborted, f.affected, active); !errors.Is(err, identity.ErrUnavailable) ||
		len(f.app.writes) != 0 || !f.app.caller.Access(ctx, f.affected, active.SessionID, active.Access) {
		t.Fatal("a rejected response changed the valid session or a canceled protected call made a write")
	}
	f.issue(t, ctx, f.affected, localRef("b"))
	if r := f.revoker.RevokeCompromised(ctx, signal); r.Outcome != "committed" ||
		f.app.caller.Access(ctx, f.affected, active.SessionID, active.Access) {
		t.Fatal("a fresh healthy retry did not revoke exactly once")
	}
}
