// Package appsession checks signed 1-SEC evidence at a participating Go app's
// own transaction boundary. It has no session store, credential issuer, network
// listener, or alternate login path. A successful check is not a session.
package appsession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/1sec-project/1sec/internal/prevention/identity"
)

// Evidence and Signed retain the native 1-SEC signed message representation.
type Evidence = identity.Evidence
type Signed = identity.Signed
type Scope = identity.Scope

const (
	PrimaryVerified    = identity.PrimaryVerified
	RiskClear          = identity.RiskClear
	RiskNeedsStepUp    = identity.RiskNeedsStepUp
	ChallengePassed    = identity.ChallengePassed
	SessionCompromised = identity.SessionCompromised
)

// SigningBytes is for the host's enrolled primary and risk verifiers. Accepting
// claims from a request and signing them is not identity or risk verification.
func SigningBytes(e Evidence) []byte { return identity.SigningBytes(e) }

var (
	ErrDenied = errors.New("app session evidence refused")
	ErrStepUp = errors.New("app session challenge required")
)

// Gate pins one installation, grant and durable enrollment epoch. Configure
// these and the independent verifier public keys through trusted installation
// policy, never from login/refresh requests or the signed proofs themselves.
type Gate struct {
	instance, grant, epoch string
	primary, risk          ed25519.PublicKey
}

func New(instance, grant, epoch string, primary, risk ed25519.PublicKey) (*Gate, error) {
	if !opaque(instance) || !opaque(grant) || !opaque(epoch) || !validKey(primary) || !validKey(risk) || bytes.Equal(primary, risk) {
		return nil, ErrDenied
	}
	return &Gate{instance, grant, epoch, bytes.Clone(primary), bytes.Clone(risk)}, nil
}

func validKey(k ed25519.PublicKey) bool {
	return len(k) == ed25519.PublicKeySize && !bytes.Equal(k, make([]byte, ed25519.PublicKeySize))
}

func opaque(s string) bool {
	if len(s) != 32 {
		return false
	}
	var nonzero bool
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
		nonzero = nonzero || b != '0'
	}
	return nonzero
}

// Binding comes from a current row locked by the application, not from the
// submitting client or the proof. Target is the unique, never-reused attempt
// binding for login; for revocation it is the unique current family-generation
// binding. A replacement generation gets a different target.
type Binding struct {
	Scope         Scope
	Epoch, Target string
}

func (g *Gate) verify(ctx context.Context, row Binding, msg Signed, key ed25519.PublicKey, challenge string, now time.Time) bool {
	e := msg.Evidence
	return ctx != nil && ctx.Err() == nil && len(key) == ed25519.PublicKeySize &&
		opaque(row.Scope.SubjectID) && opaque(row.Target) && row.Scope.InstanceID == g.instance && row.Scope.GrantID == g.grant &&
		row.Epoch == g.epoch && e.Scope == row.Scope && e.Epoch == row.Epoch && e.Target == row.Target && opaque(e.ID) && e.Challenge == challenge &&
		e.ObservedMS >= now.Add(-30*time.Second).UnixMilli() && e.ObservedMS <= now.UnixMilli() &&
		ed25519.Verify(key, SigningBytes(e), msg.Signature[:])
}

// BeforeIssue checks an unused, app-verified attempt inside the transaction
// that will consume it. Only nil permits ordinary app issuance. On ErrStepUp
// the app may persist a challenge instead, but must not issue any credentials.
func (g *Gate) BeforeIssue(ctx context.Context, attempt Binding, primary, risk Signed) error {
	if g == nil {
		return ErrDenied
	}
	now := time.Now()
	p, r := primary.Evidence, risk.Evidence
	if p.Kind != PrimaryVerified || (r.Kind != RiskClear && r.Kind != RiskNeedsStepUp) ||
		r.ObservedMS < p.ObservedMS || !g.verify(ctx, attempt, primary, g.primary, "", now) || !g.verify(ctx, attempt, risk, g.risk, "", now) || ctx.Err() != nil {
		return ErrDenied
	}
	if r.Kind == RiskNeedsStepUp {
		return ErrStepUp
	}
	return nil
}

// AfterChallenge checks proof against the pending, unused challenge in the
// locked attempt. The app creates and consumes its own challenge exactly once.
// The app must also apply its own (possibly earlier) challenge expiry.
func (g *Gate) AfterChallenge(ctx context.Context, attempt Binding, challenge string, opened time.Time, proof Signed) error {
	now := time.Now()
	if g == nil || !opaque(challenge) || opened.IsZero() || opened.After(now) || !now.Before(opened.Add(90*time.Second)) ||
		proof.Evidence.ObservedMS < opened.UnixMilli() || proof.Evidence.Kind != ChallengePassed ||
		!g.verify(ctx, attempt, proof, g.primary, challenge, now) || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}

// BeforeRevoke admits a fresh, risk-signed finding only for the current
// app-selected family generation. The app must commit revocation and fence
// refresh and protected writes against the same durable owner. This function
// never reports or promises that any session was revoked.
func (g *Gate) BeforeRevoke(ctx context.Context, family Binding, finding Signed) error {
	if g == nil || finding.Evidence.Kind != SessionCompromised ||
		!g.verify(ctx, family, finding, g.risk, "", time.Now()) || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
