package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

type Mode uint8

const (
	Off Mode = iota
	DryRun
	Enforce
)

const (
	capacity     = 256
	challengeTTL = 90 * time.Second
	accessTTL    = 2 * time.Minute
	familyTTL    = 10 * time.Minute
)

var (
	ErrDenied      = errors.New("identity session not authorized")
	ErrUnavailable = errors.New("identity session authority unavailable")
	ErrUnconfirmed = errors.New("protected operation not confirmed")
)

type Config struct {
	InstanceID, GrantID string
	Mode                Mode
	IdentityAuthority   ed25519.PublicKey
	RiskAuthority       ed25519.PublicKey
}

// Receipt contains only opaque, local scope references and fixed meanings.
// It does not prove an external effect. Check the authority's read path.
type Receipt struct {
	InstanceID string `json:"instance_id,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
	AlertID    string `json:"alert_id,omitempty"`
	ActionID   string `json:"action_id,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
}

type Credentials struct {
	SessionID string `json:"-"`
	Access    string `json:"-"`
	Refresh   string `json:"-"`
}

type Issuance struct {
	Receipt   Receipt     `json:"receipt"`
	Challenge string      `json:"-"`
	Session   Credentials `json:"-"`
}

type attempt struct {
	scope     Scope
	challenge string
	started   time.Time
	expires   time.Time
	used      bool
	observed  int64 // when the proof says it was made
	receipt   Receipt
}

type session struct {
	scope              Scope
	access             [sha256.Size]byte
	refresh            [sha256.Size]byte
	accessExpires      time.Time
	familyExpires      time.Time
	revocation         Receipt
	revocationEvidence [sha256.Size]byte
}

// Adapter is a bounded, process-local reference session authority, not an IdP
// integration or a durable multi-node store. One lock defines the ordering of
// issuance, family rotation, exact revocation and protected commits.
type Adapter struct{ *adapterState }

// Copying an adapter handle does not create another grant or another lock.
type adapterState struct {
	mu                     sync.Mutex
	instance, grant, epoch string
	mode                   Mode
	identity, risk         ed25519.PublicKey
	now                    func() time.Time
	ready                  bool
	attempts               map[string]attempt
	forgotten              int64 // proofs up to here may have been used; see prune
	sessions               map[string]*session
}

func New(cfg Config) (*Adapter, error) {
	if !opaque(cfg.InstanceID) || !opaque(cfg.GrantID) || cfg.Mode > Enforce ||
		len(cfg.IdentityAuthority) != ed25519.PublicKeySize || len(cfg.RiskAuthority) != ed25519.PublicKeySize ||
		bytes.Equal(cfg.IdentityAuthority, cfg.RiskAuthority) {
		return nil, ErrUnavailable
	}
	epoch, err := randomHex(16)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Adapter{&adapterState{
		instance: cfg.InstanceID, grant: cfg.GrantID, epoch: epoch, mode: cfg.Mode,
		identity: bytes.Clone(cfg.IdentityAuthority), risk: bytes.Clone(cfg.RiskAuthority),
		now: time.Now, ready: true, attempts: make(map[string]attempt), sessions: make(map[string]*session),
	}}, nil
}

func (a *Adapter) initialized() bool { return a != nil && a.adapterState != nil }

// Epoch is needed by the configured local issuers. A newly constructed
// authority accepts neither earlier evidence nor earlier session credentials.
func (a *Adapter) Epoch() string {
	if !a.initialized() {
		return ""
	}
	return a.epoch
}

// Retire permanently stops this local grant. A new enrolled grant requires a
// new adapter and boot epoch; no old credential is imported.
func (a *Adapter) Retire() {
	if !a.initialized() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ready = false
	clear(a.attempts)
	clear(a.sessions)
}

func status(outcome, reason string) Receipt { return Receipt{Outcome: outcome, Reason: reason} }

func (a *Adapter) audit(e Evidence, kind, outcome, reason string) Receipt {
	id := sha256.Sum256([]byte(a.epoch + "\x00" + a.instance + "\x00" + a.grant + "\x00" +
		e.Scope.SubjectID + "\x00" + e.Target + "\x00" + e.ID + "\x00" + kind))
	return Receipt{a.instance, a.grant, e.ID, hex.EncodeToString(id[:16]), outcome, reason}
}

func randomHex(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (a *Adapter) prune(now time.Time) {
	for id, it := range a.attempts {
		if !now.Before(it.expires) {
			// Forgotten attempts must stay used even if the clock is set back.
			a.forgotten = max(a.forgotten, it.observed)
			delete(a.attempts, id)
		}
	}
	for id, s := range a.sessions {
		if !now.Before(s.familyExpires) {
			delete(a.sessions, id)
		}
	}
}

// Begin is called before issuing any credentials, after the app has performed
// primary authentication. Enforce requires a fresh risk decision for this exact
// attempt. Absence, invalidity or outage does not turn into "clear."
func (a *Adapter) Begin(ctx context.Context, primary, risk Signed) Issuance {
	if !a.initialized() {
		return Issuance{Receipt: status("unavailable", "authority_unavailable")}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || ctx == nil || ctx.Err() != nil {
		return Issuance{Receipt: status("unavailable", "authority_unavailable")}
	}
	now := a.now()
	e := primary.Evidence
	if e.Kind != PrimaryVerified || !a.verify(primary, now) {
		return Issuance{Receipt: status("denied", "primary_unverified")}
	}
	r := risk.Evidence
	validRisk := (r.Kind == RiskClear || r.Kind == RiskNeedsStepUp) && r.Scope == e.Scope &&
		r.Target == e.Target && r.ObservedMS >= e.ObservedMS && a.verify(risk, now)
	if a.mode == Enforce && !validRisk {
		return Issuance{Receipt: status("unavailable", "risk_unverified")}
	}
	a.prune(now)
	if it, found := a.attempts[e.Target]; found {
		if !it.used && it.scope == e.Scope && validRisk && it.receipt.AlertID == r.ID && r.Kind == RiskNeedsStepUp {
			return Issuance{Receipt: it.receipt, Challenge: it.challenge}
		}
		return Issuance{Receipt: status("denied", "attempt_not_reusable")}
	}
	if e.ObservedMS <= a.forgotten {
		return Issuance{Receipt: status("denied", "attempt_not_reusable")}
	}
	if len(a.attempts) >= capacity {
		return Issuance{Receipt: status("unavailable", "admission_capacity")}
	}
	it := attempt{scope: e.Scope, observed: e.ObservedMS, started: now, expires: now.Add(challengeTTL)}
	if a.mode == Enforce && r.Kind == RiskNeedsStepUp {
		challenge, err := randomHex(16)
		if err != nil {
			return Issuance{Receipt: status("unavailable", "challenge_unavailable")}
		}
		it.challenge = challenge
		it.receipt = a.audit(r, "pre_session", "withheld", "challenge_required")
		a.attempts[e.Target] = it
		return Issuance{Receipt: it.receipt, Challenge: challenge}
	}
	if a.mode == DryRun && validRisk && r.Kind == RiskNeedsStepUp {
		it.receipt = a.audit(r, "pre_session", "dry_run", "would_require_challenge")
	}
	return a.issue(ctx, e.Target, it, now)
}

// Complete accepts only a fresh challenge proof for the same actor, grant,
// attempt and server-issued challenge. A failed or replayed proof issues nothing.
func (a *Adapter) Complete(ctx context.Context, proof Signed) Issuance {
	if !a.initialized() {
		return Issuance{Receipt: status("unavailable", "authority_unavailable")}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || ctx == nil || ctx.Err() != nil {
		return Issuance{Receipt: status("unavailable", "authority_unavailable")}
	}
	now := a.now()
	e := proof.Evidence
	if e.Kind != ChallengePassed || !a.verify(proof, now) {
		return Issuance{Receipt: status("denied", "challenge_unverified")}
	}
	a.prune(now)
	it, found := a.attempts[e.Target]
	if !found || it.used || it.scope != e.Scope || it.challenge != e.Challenge || e.ObservedMS < it.started.UnixMilli() {
		return Issuance{Receipt: status("denied", "challenge_unverified")}
	}
	it.receipt.Outcome, it.receipt.Reason = "issued", "challenge_verified"
	return a.issue(ctx, e.Target, it, now)
}

func (a *Adapter) issue(ctx context.Context, target string, it attempt, now time.Time) Issuance {
	if len(a.sessions) >= capacity {
		return Issuance{Receipt: status("unavailable", "admission_capacity")}
	}
	id, err := randomHex(16)
	if err != nil || a.sessions[id] != nil {
		return Issuance{Receipt: status("unavailable", "issuer_unavailable")}
	}
	s := &session{scope: it.scope, familyExpires: now.Add(familyTTL)}
	out, ok := s.rotate(ctx, id, now)
	// The initial pair isn't authoritative until both records are published.
	// A canceled operation must leave the same attempt available to retry.
	if ctx.Err() != nil {
		return Issuance{Receipt: status("unavailable", "authority_unavailable")}
	}
	if !ok {
		return Issuance{Receipt: status("unavailable", "issuer_unavailable")}
	}
	it.used, it.challenge = true, ""
	a.attempts[target], a.sessions[id] = it, s
	if it.receipt.Outcome == "" {
		it.receipt = status("issued", "primary_verified")
	}
	return Issuance{Receipt: it.receipt, Session: out}
}

func (s *session) rotate(ctx context.Context, id string, now time.Time) (Credentials, bool) {
	access, e1 := randomHex(32)
	refresh, e2 := randomHex(32)
	if e1 != nil || e2 != nil {
		return Credentials{}, false
	}
	accessHash, refreshHash := sha256.Sum256([]byte(access)), sha256.Sum256([]byte(refresh))
	expires := now.Add(accessTTL)
	// Recheck after preparing the pair, at the write boundary under the
	// adapter lock. A later cancellation cannot undo a committed rotation.
	if ctx.Err() != nil {
		return Credentials{}, false
	}
	s.access, s.refresh, s.accessExpires = accessHash, refreshHash, expires
	return Credentials{id, access, refresh}, true
}

func (a *Adapter) authenticate(sc Scope, id, token string, refresh bool, now time.Time) *session {
	if !a.scoped(sc) || !opaque(id) || len(token) != 64 {
		return nil
	}
	s := a.sessions[id]
	if s == nil || s.scope != sc || s.revocation.Outcome != "" || !now.Before(s.familyExpires) {
		return nil
	}
	want := s.access
	if refresh {
		want = s.refresh
	} else if !now.Before(s.accessExpires) {
		return nil
	}
	actual := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(want[:], actual[:]) != 1 {
		return nil
	}
	return s
}

func (a *Adapter) Access(ctx context.Context, sc Scope, id, access string) bool {
	if !a.initialized() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ready && ctx != nil && ctx.Err() == nil && a.authenticate(sc, id, access, false, a.now()) != nil
}

func (a *Adapter) Refresh(ctx context.Context, sc Scope, id, refresh string) (Credentials, error) {
	if !a.initialized() {
		return Credentials{}, ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || ctx == nil || ctx.Err() != nil {
		return Credentials{}, ErrUnavailable
	}
	now := a.now()
	s := a.authenticate(sc, id, refresh, true, now)
	if s == nil {
		return Credentials{}, ErrDenied
	}
	c, ok := s.rotate(ctx, id, now)
	if !ok {
		return Credentials{}, ErrUnavailable
	}
	return c, nil
}

// WithSensitiveAccess rechecks the current authority at the actual local
// commit. The callback must be a bounded local transaction, not network or
// arbitrary user code, and must not reenter this adapter.
func (a *Adapter) WithSensitiveAccess(ctx context.Context, sc Scope, id, access string, commit func() error) error {
	if !a.initialized() {
		return ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if commit == nil || a.authenticate(sc, id, access, false, a.now()) == nil {
		return ErrDenied
	}
	if err := commit(); err != nil {
		return ErrUnconfirmed
	}
	return nil
}

// Revoke accepts one exact trusted compromise signal and invalidates the
// current credential pair and all successor refresh rotations for this one
// session family. No IP or neighbouring session is selected.
func (a *Adapter) Revoke(ctx context.Context, signal Signed) Receipt {
	if !a.initialized() {
		return status("unavailable", "authority_unavailable")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || ctx == nil || ctx.Err() != nil {
		return status("unavailable", "authority_unavailable")
	}
	now := a.now()
	e := signal.Evidence
	if e.Kind != SessionCompromised || !a.verify(signal, now) {
		return status("denied", "compromise_unverified")
	}
	s := a.sessions[e.Target]
	if s == nil || s.scope != e.Scope || !now.Before(s.familyExpires) {
		return status("denied", "session_not_matched")
	}
	if a.mode != Enforce {
		if a.mode == DryRun {
			return a.audit(e, "revoke_family", "dry_run", "would_revoke")
		}
		return status("off", "enforcement_disabled")
	}
	digest := sha256.Sum256(SigningBytes(e))
	if s.revocation.Outcome != "" {
		if e.ID != s.revocation.AlertID {
			return Receipt{InstanceID: a.instance, GrantID: a.grant, AlertID: e.ID, Outcome: "no_effect", Reason: "already_revoked"}
		}
		if digest != s.revocationEvidence {
			return Receipt{InstanceID: a.instance, GrantID: a.grant, AlertID: e.ID, Outcome: "denied", Reason: "finding_binding_conflict"}
		}
		return s.revocation
	}
	s.access, s.refresh = [sha256.Size]byte{}, [sha256.Size]byte{}
	s.revocationEvidence = digest
	s.revocation = a.audit(e, "revoke_family", "committed", "session_family_revoked")
	return s.revocation
}
