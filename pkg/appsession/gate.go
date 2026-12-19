/*
Package appsession verifies 1-SEC evidence and calls the participating
application's mutations inside its existing session transaction.

The app, not this package, owns credential issuance, durable state, lifecycle
policy and the ordinary authentication and protected-operation entry points.
*/
package appsession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/1sec-project/1sec/internal/prevention/identity"
)

type Evidence = identity.Evidence
type Signed = identity.Signed
type Scope = identity.Scope
type Kind = identity.Kind

const (
	PrimaryVerified    = identity.PrimaryVerified
	RiskClear          = identity.RiskClear
	RiskNeedsStepUp    = identity.RiskNeedsStepUp
	ChallengePassed    = identity.ChallengePassed
	SessionCompromised = identity.SessionCompromised
	proofTTL           = 30 * time.Second
	challengeTTL       = 90 * time.Second
)

// SigningBytes is the native representation for the app's independent,
// enrolled verifiers. No request content is itself proof to sign.
func SigningBytes(e Evidence) []byte { return identity.SigningBytes(e) }

var (
	ErrDenied      = errors.New("app session evidence refused")
	ErrUnavailable = errors.New("app session commit not confirmed")
)

// Gate pins one installation and verification policy. It has no session
// store; a cached Gate never establishes that its policy is still current.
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
	var zero [ed25519.PublicKeySize]byte
	return len(k) == ed25519.PublicKeySize && !bytes.Equal(k, zero[:])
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

// Enrollment is the app's current, locked installation record. Change Epoch
// when the grant or verifier policy changes and never revive an old epoch.
type Enrollment struct {
	InstanceID, GrantID, Epoch string
	Active                     bool
	ExpiresAt                  time.Time
}

// Binding is persisted application state. Target is a unique, non-reused
// login attempt or family-generation ID, not a credential or raw account ID.
type Binding struct {
	Scope         Scope
	Epoch, Target string
}

type AttemptStage uint8

const (
	AttemptFresh AttemptStage = iota + 1
	AttemptChallengePending
	AttemptClosed
)

type Challenge struct {
	ID, DecisionID string
	OpenedAt       time.Time
}

// Attempt identifies the current expected verifier evidence by app-selected
// IDs. A changed decision or challenge is a new row revision. Proof IDs must
// be immutable identifiers assigned by trusted verifiers, never by a client.
type Attempt struct {
	Binding
	Stage                 AttemptStage
	Revision              uint64
	CreatedAt, ExpiresAt  time.Time
	PrimaryID, DecisionID string
	Decision              Kind
	Pending               Challenge
}

type FamilyStage uint8

const (
	FamilyActive FamilyStage = iota + 1
	FamilyRevoked
)

type Family struct {
	Binding
	Ref       string // The stable app family reference, not its current generation.
	Stage     FamilyStage
	Revision  uint64
	ExpiresAt time.Time
}

type Outcome uint8

const (
	NoConfirmedCommit Outcome = iota
	AppIssuedSession
	AppOpenedChallenge
	AppRevokedFamily
)

// Store is implemented by the participating app, not by an HTTP client or the
// 1-SEC engine. Transact must call work synchronously at most once, rollback on
// its error, and return nil only after successful durable commit. It must keep
// enrollment and state checks in the same serialization boundary as the named
// mutation. Refresh and protected writes must use that same ordering.
type Store interface {
	Transact(ctx context.Context, work func(Tx) error) error
}

// Tx binds reads and mutations to the same app-owned transaction. Reads select
// current records, lock them or establish equivalent serializable write
// fences, and keep those fences until commit. Mutations must validate the
// supplied revision and enrollment still hold (including applicable expiry),
// change only that exact record and its owned session state, and not mint a
// new family on retry or send any credential or external side effect.
// An absent row must not be replaced by a default.
type Tx interface {
	CurrentEnrollment(ctx context.Context, instanceID string) (Enrollment, error)
	CurrentAttempt(ctx context.Context, target string) (Attempt, error)
	CurrentFamily(ctx context.Context, ref string) (Family, error)
	OpenChallenge(ctx context.Context, attempt Attempt) error
	IssueSession(ctx context.Context, attempt Attempt) error
	RevokeFamily(ctx context.Context, family Family) error
}

func (g *Gate) active(e Enrollment, at time.Time) bool {
	return opaque(g.instance) && opaque(g.grant) && opaque(g.epoch) && e.Active && at.Before(e.ExpiresAt) && e.InstanceID == g.instance && e.GrantID == g.grant && e.Epoch == g.epoch
}

func (g *Gate) scoped(b Binding) bool {
	return b.Scope.InstanceID == g.instance && b.Scope.GrantID == g.grant && b.Epoch == g.epoch && opaque(b.Scope.SubjectID) && opaque(b.Target)
}

func verified(b Binding, s Signed, k ed25519.PublicKey, challenge string, now time.Time) bool {
	e := s.Evidence
	return e.Scope == b.Scope && e.Epoch == b.Epoch && e.Target == b.Target && opaque(e.ID) && e.Challenge == challenge &&
		e.ObservedMS >= now.Add(-proofTTL).UnixMilli() && e.ObservedMS <= now.UnixMilli() && ed25519.Verify(k, SigningBytes(e), s.Signature[:])
}

func (g *Gate) run(ctx context.Context, store Store, work func(Tx, Enrollment) (Outcome, error)) (Outcome, error) {
	if g == nil || !validKey(g.primary) || !validKey(g.risk) || ctx == nil || ctx.Err() != nil || store == nil {
		return NoConfirmedCommit, ErrUnavailable
	}
	calls := 0
	result := NoConfirmedCommit
	var refusal error
	err := store.Transact(ctx, func(tx Tx) error {
		calls++
		if calls != 1 || tx == nil || ctx.Err() != nil {
			return ErrUnavailable
		}
		e, readErr := tx.CurrentEnrollment(ctx, g.instance)
		if readErr != nil {
			return ErrUnavailable
		}
		if !g.active(e, time.Now()) {
			refusal = ErrDenied
			return refusal
		}
		result, refusal = work(tx, e)
		if refusal != nil {
			return refusal
		}
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if refusal == ErrDenied {
		return NoConfirmedCommit, ErrDenied
	}
	if calls != 1 || err != nil || refusal != nil || result == NoConfirmedCommit {
		return NoConfirmedCommit, ErrUnavailable
	}
	return result, nil
}

func (g *Gate) usableAttempt(a Attempt, target string, t time.Time) bool {
	return g.scoped(a.Binding) && a.Target == target && a.Revision != 0 && !a.CreatedAt.IsZero() && !a.CreatedAt.After(t) && t.Before(a.ExpiresAt) && opaque(a.PrimaryID) && opaque(a.DecisionID)
}

// Begin uses the current fresh app attempt. It cannot issue from a pending or
// closed attempt. The app opens a challenge or issues, never both.
func (g *Gate) Begin(ctx context.Context, store Store, target string, primary, risk Signed) (Outcome, error) {
	if !opaque(target) {
		return NoConfirmedCommit, ErrDenied
	}
	return g.run(ctx, store, func(tx Tx, e Enrollment) (Outcome, error) {
		a, err := tx.CurrentAttempt(ctx, target)
		if err != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		now := time.Now()
		p, r := primary.Evidence, risk.Evidence
		if !g.active(e, now) || !g.usableAttempt(a, target, now) || a.Stage != AttemptFresh || a.Pending != (Challenge{}) ||
			p.Kind != PrimaryVerified || p.ID != a.PrimaryID || p.ObservedMS < a.CreatedAt.UnixMilli() ||
			r.ID != a.DecisionID || r.Kind != a.Decision || (r.Kind != RiskClear && r.Kind != RiskNeedsStepUp) || r.ObservedMS < p.ObservedMS ||
			!verified(a.Binding, primary, g.primary, "", now) || !verified(a.Binding, risk, g.risk, "", now) {
			return NoConfirmedCommit, ErrDenied
		}
		if ctx.Err() != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		if r.Kind == RiskNeedsStepUp {
			if tx.OpenChallenge(ctx, a) != nil {
				return NoConfirmedCommit, ErrUnavailable
			}
			return AppOpenedChallenge, nil
		}
		if tx.IssueSession(ctx, a) != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		return AppIssuedSession, nil
	})
}

// Complete uses the app's current challenge for its still-current step-up
// decision. The app issues and closes the attempt in the same transaction.
func (g *Gate) Complete(ctx context.Context, store Store, target string, proof Signed) (Outcome, error) {
	if !opaque(target) {
		return NoConfirmedCommit, ErrDenied
	}
	return g.run(ctx, store, func(tx Tx, e Enrollment) (Outcome, error) {
		a, err := tx.CurrentAttempt(ctx, target)
		if err != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		now := time.Now()
		p := a.Pending
		if !g.active(e, now) || !g.usableAttempt(a, target, now) || a.Stage != AttemptChallengePending ||
			a.Decision != RiskNeedsStepUp || p.DecisionID != a.DecisionID ||
			!opaque(p.ID) || p.OpenedAt.Before(a.CreatedAt) || p.OpenedAt.After(now) || !now.Before(p.OpenedAt.Add(challengeTTL)) ||
			proof.Evidence.Kind != ChallengePassed || proof.Evidence.ObservedMS < p.OpenedAt.UnixMilli() ||
			!verified(a.Binding, proof, g.primary, p.ID, now) {
			return NoConfirmedCommit, ErrDenied
		}
		if ctx.Err() != nil || tx.IssueSession(ctx, a) != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		return AppIssuedSession, nil
	})
}

// Revoke takes the stable app family reference selected by the enrolled
// responder. The app resolves and revokes only its currently active generation.
func (g *Gate) Revoke(ctx context.Context, store Store, ref string, finding Signed) (Outcome, error) {
	if !opaque(ref) {
		return NoConfirmedCommit, ErrDenied
	}
	return g.run(ctx, store, func(tx Tx, e Enrollment) (Outcome, error) {
		f, err := tx.CurrentFamily(ctx, ref)
		if err != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		now := time.Now()
		if !g.active(e, now) || !g.scoped(f.Binding) || f.Ref != ref || f.Revision == 0 || f.Stage != FamilyActive || !now.Before(f.ExpiresAt) ||
			finding.Evidence.Kind != SessionCompromised || !verified(f.Binding, finding, g.risk, "", now) {
			return NoConfirmedCommit, ErrDenied
		}
		if ctx.Err() != nil || tx.RevokeFamily(ctx, f) != nil {
			return NoConfirmedCommit, ErrUnavailable
		}
		return AppRevokedFamily, nil
	})
}
