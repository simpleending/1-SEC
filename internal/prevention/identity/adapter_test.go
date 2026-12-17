package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func handle(ch string) string { return strings.Repeat(ch, 32) }

type fixture struct {
	a              *Adapter
	scope, peer    Scope
	idKey, riskKey ed25519.PrivateKey
	source, peerIP string
}

func setup(t *testing.T, mode Mode) fixture {
	t.Helper()
	f := fixture{
		scope:   Scope{handle("1"), handle("2"), handle("3")},
		peer:    Scope{handle("1"), handle("2"), handle("4")},
		idKey:   ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)),
		riskKey: ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", ed25519.SeedSize))),
		source:  "192.0.2.10", peerIP: "192.0.2.10",
	}
	var err error
	f.a, err = New(Config{f.scope.InstanceID, f.scope.GrantID, mode, f.idKey.Public().(ed25519.PublicKey), f.riskKey.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f.a.now = func() time.Time { return now }
	return f
}

func signed(e Evidence, key ed25519.PrivateKey) Signed {
	s := Signed{Evidence: e}
	copy(s.Signature[:], ed25519.Sign(key, SigningBytes(e)))
	return s
}

func (f fixture) signal(k Kind, sc Scope, id, alert, challenge string) Signed {
	e := Evidence{k, sc, f.a.Epoch(), alert, id, challenge, f.a.now().UnixMilli()}
	key := f.riskKey
	if k == PrimaryVerified || k == ChallengePassed {
		key = f.idKey
	}
	return signed(e, key)
}

func (f fixture) issued(t *testing.T, sc Scope, attempt string) Credentials {
	t.Helper()
	r := f.a.Begin(ctx, f.signal(PrimaryVerified, sc, attempt, handle("5"), ""),
		f.signal(RiskClear, sc, attempt, handle("6"), ""))
	if r.Session.Access == "" || r.Session.Refresh == "" || r.Session.SessionID == "" {
		t.Fatalf("known-good fixture did not issue: %s", r.Receipt.Reason)
	}
	return r.Session
}

func (f fixture) newPrimary(attempt string) Signed {
	return f.signal(PrimaryVerified, f.scope, attempt, handle("5"), "")
}

func TestIdentityPreventionWithholdsBeforeIssuanceAndRequiresBoundProof(t *testing.T) {
	f := setup(t, Enforce)
	if f.source != f.peerIP {
		t.Fatal("fixture must model shared network address")
	}
	peer := f.issued(t, f.peer, handle("a"))
	attempt := handle("b")
	primary := f.newPrimary(attempt)
	risk := f.signal(RiskNeedsStepUp, f.scope, attempt, handle("7"), "")
	start := time.Now()
	reply := f.a.Begin(ctx, primary, risk)
	if reply.Receipt.Outcome != "withheld" || reply.Challenge == "" || reply.Session != (Credentials{}) ||
		len(f.a.sessions) != 1 || f.a.Access(ctx, f.scope, reply.Session.SessionID, reply.Session.Access) ||
		!f.a.Access(ctx, f.peer, peer.SessionID, peer.Access) {
		t.Fatal("initial issuance was not withheld or a legitimate peer lost access")
	}
	t.Logf("trusted step-up to denied first issuance/readback: %s (one local fixture)", time.Since(start))
	if next := f.a.Begin(ctx, primary, risk); next.Challenge != reply.Challenge || next.Receipt != reply.Receipt ||
		next.Session != (Credentials{}) {
		t.Fatal("retry did not return the exact pending challenge")
	}
	clear := f.signal(RiskClear, f.scope, attempt, handle("7"), "")
	if next := f.a.Begin(ctx, primary, clear); next.Session != (Credentials{}) {
		t.Fatal("clear reassessment bypassed a pending challenge")
	}
	for _, proof := range []Signed{
		{},
		f.signal(ChallengePassed, f.peer, attempt, handle("8"), reply.Challenge),
		f.signal(ChallengePassed, f.scope, handle("c"), handle("8"), reply.Challenge),
		f.signal(ChallengePassed, f.scope, attempt, handle("8"), handle("d")),
	} {
		if got := f.a.Complete(ctx, proof); got.Session != (Credentials{}) {
			t.Fatal("unverified or mismatched proof issued a credential")
		}
	}
	proof := f.signal(ChallengePassed, f.scope, attempt, handle("8"), reply.Challenge)
	issued := f.a.Complete(ctx, proof)
	if issued.Receipt.Reason != "challenge_verified" || len(f.a.sessions) != 2 ||
		!f.a.Access(ctx, f.scope, issued.Session.SessionID, issued.Session.Access) {
		t.Fatal("correct proof did not create a usable session")
	}
	if f.a.Complete(ctx, proof).Session != (Credentials{}) || f.a.Begin(ctx, primary, risk).Session != (Credentials{}) ||
		!f.a.Access(ctx, f.peer, peer.SessionID, peer.Access) {
		t.Fatal("proof replay issued a second session or affected the peer")
	}
}

func TestIdentityPreventionRevokesOnlyExactFamilyAndNextProtectedCommit(t *testing.T) {
	f := setup(t, Enforce)
	old := f.issued(t, f.scope, handle("a"))
	current, err := f.a.Refresh(ctx, f.scope, old.SessionID, old.Refresh)
	if err != nil {
		t.Fatal("known-good refresh failed before revocation")
	}
	peer := f.issued(t, f.peer, handle("b"))
	otherFamily := f.issued(t, f.scope, handle("c"))
	applied := 0
	op := func() error { applied++; return nil }
	if f.source != f.peerIP || f.a.WithSensitiveAccess(ctx, f.scope, current.SessionID, current.Access, op) != nil {
		t.Fatal("compromise fixture not initially usable or peer not sharing network address")
	}
	signal := f.signal(SessionCompromised, f.scope, current.SessionID, handle("9"), "")
	start := time.Now()
	r := f.a.Revoke(ctx, signal)
	if r.Outcome != "committed" || r.InstanceID != f.scope.InstanceID || r.GrantID != f.scope.GrantID ||
		r.AlertID != signal.Evidence.ID || !opaque(r.ActionID) {
		t.Fatal("receipt did not bind the trusted decision to its exact local action")
	}
	for _, pair := range []Credentials{old, current} {
		if f.a.Access(ctx, f.scope, pair.SessionID, pair.Access) {
			t.Fatal("previous access remained valid")
		}
		refreshed, err := f.a.Refresh(ctx, f.scope, pair.SessionID, pair.Refresh)
		if !errors.Is(err, ErrDenied) || refreshed != (Credentials{}) {
			t.Fatal("an earlier family generation still refreshed")
		}
	}
	if !errors.Is(f.a.WithSensitiveAccess(ctx, f.scope, current.SessionID, current.Access, op), ErrDenied) || applied != 1 {
		t.Fatal("revoked access reached a protected commit")
	}
	t.Logf("one trusted compromise to access/refresh/protected-operation denial readbacks: %s", time.Since(start))
	distinct := f.signal(SessionCompromised, f.scope, current.SessionID, handle("d"), "")
	if got := f.a.Revoke(ctx, distinct); got.Outcome != "no_effect" || got.Reason != "already_revoked" ||
		got.AlertID != distinct.Evidence.ID || got.ActionID != "" {
		t.Fatal("a new finding inherited another finding's action")
	}
	conflict := signal.Evidence
	conflict.ObservedMS--
	if got := f.a.Revoke(ctx, signed(conflict, f.riskKey)); got.Outcome != "denied" ||
		got.Reason != "finding_binding_conflict" || got.ActionID != "" {
		t.Fatal("an altered finding was accepted as an exact replay")
	}
	if f.a.Revoke(ctx, signal) != r {
		t.Fatal("same trusted revocation did not return its first receipt")
	}
	if f.a.WithSensitiveAccess(ctx, f.peer, peer.SessionID, peer.Access, op) != nil || applied != 2 ||
		!f.a.Access(ctx, f.scope, otherFamily.SessionID, otherFamily.Access) {
		t.Fatal("another subject or family was affected")
	}
	if newPeer, err := f.a.Refresh(ctx, f.peer, peer.SessionID, peer.Refresh); err != nil || newPeer.Access == "" {
		t.Fatal("same-address peer could not refresh")
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), f.source) || strings.Contains(string(b), current.Access) ||
		strings.Contains(string(b), current.Refresh) || strings.Contains(string(b), f.scope.SubjectID) || strings.Contains(string(b), current.SessionID) {
		t.Fatal("local audit included sensitive values")
	}
	t.Logf("synthetic scope and action: %s", b)
}

func TestIdentityPreventionRejectsUntrustedStaleAndMismatchedEvidence(t *testing.T) {
	f := setup(t, Enforce)
	session := f.issued(t, f.scope, handle("a"))
	good := f.signal(SessionCompromised, f.scope, session.SessionID, handle("9"), "").Evidence
	for _, tweak := range []func(*Evidence){
		func(e *Evidence) { e.Scope.InstanceID = handle("a") },
		func(e *Evidence) { e.Scope.GrantID = handle("a") },
		func(e *Evidence) { e.Scope.SubjectID = f.peer.SubjectID },
		func(e *Evidence) { e.Epoch = handle("a") },
		func(e *Evidence) { e.Target = handle("b") },
		func(e *Evidence) { e.ObservedMS -= 31_000 },
		func(e *Evidence) { e.ObservedMS += 1_000 },
		func(e *Evidence) { e.Kind = RiskNeedsStepUp },
	} {
		e := good
		tweak(&e)
		if got := f.a.Revoke(ctx, signed(e, f.riskKey)); got.Outcome == "committed" {
			t.Fatal("ambiguous or expired evidence reached session revocation")
		}
	}
	if f.a.Revoke(ctx, signed(good, f.idKey)).Outcome == "committed" ||
		!f.a.Access(ctx, f.scope, session.SessionID, session.Access) {
		t.Fatal("identity proof key was mistaken for a risk authority")
	}
	if got := f.a.Begin(ctx, f.newPrimary(handle("d")), Signed{}); got.Session != (Credentials{}) ||
		got.Receipt.Reason != "risk_unverified" {
		t.Fatal("missing risk authority silently admitted a session")
	}
}

func TestIdentityPreventionOutageFailsClosedAndRecoveryCanRetry(t *testing.T) {
	f := setup(t, Enforce)
	session := f.issued(t, f.scope, handle("a"))
	f.a.mu.Lock()
	f.a.ready = false
	f.a.mu.Unlock()
	a := f.scope
	s := f.signal(SessionCompromised, a, session.SessionID, handle("9"), "")
	got := f.a.Revoke(ctx, s)
	if got.Outcome != "unavailable" || got.ActionID != "" ||
		f.a.Begin(ctx, f.newPrimary(handle("b")), f.signal(RiskClear, a, handle("b"), handle("6"), "")).Session != (Credentials{}) ||
		f.a.Access(ctx, a, session.SessionID, session.Access) {
		t.Fatal("failure invented a committed receipt or accepted a credential")
	}
	if _, err := f.a.Refresh(ctx, a, session.SessionID, session.Refresh); !errors.Is(err, ErrUnavailable) {
		t.Fatal("outage did not withhold refresh")
	}
	if err := f.a.WithSensitiveAccess(ctx, a, session.SessionID, session.Access, func() error {
		t.Fatal("unavailable authority permitted commit")
		return nil
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("outage did not withhold operation")
	}
	f.a.mu.Lock()
	f.a.ready = true
	f.a.mu.Unlock()
	committed := f.a.Revoke(ctx, s)
	if committed.Outcome != "committed" || f.a.Revoke(ctx, s) != committed ||
		f.a.Access(ctx, a, session.SessionID, session.Access) {
		t.Fatal("healthy exact retry didn't commit once")
	}
}

func TestIdentityPreventionOffDryRunAndRestartKeepAuthorityBoundaries(t *testing.T) {
	for _, mode := range []Mode{Off, DryRun} {
		f := setup(t, mode)
		attemptID := handle("a")
		risk := f.signal(RiskNeedsStepUp, f.scope, attemptID, handle("7"), "")
		primary := f.newPrimary(attemptID)
		got := f.a.Begin(ctx, primary, risk)
		if got.Challenge != "" || got.Session.Access == "" ||
			(mode == DryRun && got.Receipt.Outcome != "dry_run") {
			t.Fatal("existing normal issuance would be changed by off or dry run")
		}
		s := f.signal(SessionCompromised, f.scope, got.Session.SessionID, handle("9"), "")
		if f.a.Revoke(ctx, s).Outcome == "committed" ||
			!f.a.Access(ctx, f.scope, got.Session.SessionID, got.Session.Access) {
			t.Fatal("off or dry run changed session state")
		}
		restarted, err := New(Config{f.scope.InstanceID, f.scope.GrantID, Enforce,
			f.idKey.Public().(ed25519.PublicKey), f.riskKey.Public().(ed25519.PublicKey)})
		if err != nil || restarted.Epoch() == f.a.Epoch() ||
			restarted.Begin(ctx, primary, risk).Session != (Credentials{}) ||
			restarted.Access(ctx, f.scope, got.Session.SessionID, got.Session.Access) {
			t.Fatal("the isolated reference authority revived an earlier boot")
		}
	}
}

func TestIdentityPreventionExpiredChallengeAndRetiredGrantCannotIssue(t *testing.T) {
	f := setup(t, Enforce)
	a := handle("b")
	reply := f.a.Begin(ctx, f.newPrimary(a), f.signal(RiskNeedsStepUp, f.scope, a, handle("7"), ""))
	if reply.Challenge == "" {
		t.Fatal("fixture did not establish a challenge")
	}
	future := f.a.now().Add(challengeTTL)
	f.a.now = func() time.Time { return future }
	freshProof := f.signal(ChallengePassed, f.scope, a, handle("8"), reply.Challenge)
	if f.a.Complete(ctx, freshProof).Session != (Credentials{}) {
		t.Fatal("expired challenge issued a session even with a fresh proof")
	}
	active := f.issued(t, f.scope, handle("a"))
	f.a.Retire()
	if f.a.Access(ctx, f.scope, active.SessionID, active.Access) {
		t.Fatal("retired grant permitted active credentials")
	}
	if _, err := f.a.Refresh(ctx, f.scope, active.SessionID, active.Refresh); !errors.Is(err, ErrUnavailable) {
		t.Fatal("retired grant permitted refresh")
	}
}

func TestIdentityPreventionRetiresEveryCopyOfTheSameAuthority(t *testing.T) {
	f := setup(t, Enforce)
	copy := *f.a
	primary := f.newPrimary(handle("a"))
	risk := f.signal(RiskClear, f.scope, handle("a"), handle("6"), "")
	f.a.Retire()
	if r := copy.Begin(ctx, primary, risk); r.Session != (Credentials{}) || r.Receipt.Outcome != "unavailable" {
		t.Fatal("a copied authority could issue after its grant was retired")
	}
	var zero Adapter
	if r := zero.Begin(ctx, primary, risk); r.Receipt.Outcome != "unavailable" ||
		zero.Access(ctx, f.scope, handle("a"), "") {
		t.Fatal("an uninitialized authority admitted a request")
	}
}

func TestIdentityPreventionRevocationFencesConcurrentRefreshAndProtectedCommit(t *testing.T) {
	f := setup(t, Enforce)
	s := f.issued(t, f.scope, handle("a"))
	peer := f.issued(t, f.peer, handle("b"))
	started, release := make(chan struct{}), make(chan struct{})
	firstCommit := make(chan error, 1)
	go func() {
		firstCommit <- f.a.WithSensitiveAccess(ctx, f.scope, s.SessionID, s.Access, func() error {
			close(started)
			<-release // Hold this trusted local commit at an explicit fixture boundary.
			return nil
		})
	}()
	<-started

	revokeStarted, refreshStarted := make(chan struct{}), make(chan struct{})
	revoked := make(chan Receipt, 1)
	type refreshResult struct {
		session Credentials
		err     error
	}
	refreshed := make(chan refreshResult, 1)
	signal := f.signal(SessionCompromised, f.scope, s.SessionID, handle("9"), "")
	go func() {
		close(revokeStarted)
		revoked <- f.a.Revoke(ctx, signal)
	}()
	go func() {
		close(refreshStarted)
		pair, err := f.a.Refresh(ctx, f.scope, s.SessionID, s.Refresh)
		refreshed <- refreshResult{pair, err}
	}()
	<-revokeStarted
	<-refreshStarted
	close(release)
	if <-firstCommit != nil || (<-revoked).Outcome != "committed" {
		t.Fatal("the already-started commit or exact revocation did not settle")
	}
	r := <-refreshed
	if r.err != nil && !errors.Is(r.err, ErrDenied) {
		t.Fatal("unexpected competing refresh result")
	}
	// Whichever contender got the session lock first, once revocation is
	// witnessed no returned pair can authorize the next operation.
	for _, pair := range []Credentials{s, r.session} {
		if pair == (Credentials{}) {
			continue
		}
		if f.a.WithSensitiveAccess(ctx, f.scope, pair.SessionID, pair.Access, func() error {
			t.Fatal("a pre-revocation credential committed a subsequent operation")
			return nil
		}) != ErrDenied {
			t.Fatal("subsequent protected commit did not fail closed")
		}
		if n, err := f.a.Refresh(ctx, f.scope, pair.SessionID, pair.Refresh); n != (Credentials{}) || !errors.Is(err, ErrDenied) {
			t.Fatal("revoked concurrent refresh family was reusable")
		}
	}
	if !f.a.Access(ctx, f.peer, peer.SessionID, peer.Access) {
		t.Fatal("competing operations affected a different subject")
	}
}
