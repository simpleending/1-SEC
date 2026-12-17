package core

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"sync"
	"time"
)

const localProviderPeerChallengeWindow = 10 * time.Second
const windowsProviderMediumIntegrity = 0x2000

// None of this identity is sent in a client frame. A future trusted Windows
// host must derive it from actual logged-on process/peer tokens, not a name,
// PID, config string or user-supplied claim.
type windowsProviderKeyPeer struct {
	userSID   [32]byte // digest of the canonical binary TokenUser SID
	logon     uint64   // full TOKEN_STATISTICS AuthenticationId LUID
	session   uint32   // TokenSessionId; session 0 is not interactive
	integrity uint32   // TokenIntegrityLevel RID
	elevated  bool     // TokenElevation
}

func (p windowsProviderKeyPeer) allowed() bool {
	return p.userSID != ([32]byte{}) && p.logon != 0 && p.session != 0 &&
		p.integrity == windowsProviderMediumIntegrity && !p.elevated
}

type windowsProviderPeerObservation struct {
	host, client windowsProviderKeyPeer
	local        bool // native listener proved the current connection is local
}

type localProviderPeerIntent struct {
	provider uint8 // exact enum, not a URL, free text, model ID or alias
	action   LocalProviderKeyAction
}

func localProviderPeerRoute(provider string) uint8 {
	switch provider {
	case "openrouter":
		return 1
	case "deepseek":
		return 2
	case "gemini":
		return 3
	case "anthropic":
		return 4
	case "openai":
		return 5
	default:
		return 0
	}
}

type localProviderPeerChallenge struct {
	nonce   [32]byte
	epoch   [16]byte
	expires time.Time
	intent  localProviderPeerIntent
}

type localProviderKeyPeerSession struct {
	state *localProviderKeyPeerSessionState
}

type localProviderKeyPeerSessionState struct {
	mu      sync.Mutex
	started bool
	pending localProviderPeerChallenge

	authority *LocalProviderKeyAuthority
	scope     LocalProviderKeyScope
	expected  windowsProviderKeyPeer
	probe     func(context.Context) (windowsProviderPeerObservation, error)
	handoff   func(context.Context, *LocalProviderKeyAuthority, LocalProviderKeyAction) error
	now       func() time.Time
}

// This is an unregistered handshake, not an OS endpoint. The probe and
// handoff are trusted host-side callbacks bound to one accepted connection;
// tests use fake peers. No token, key, callback, PID or scope is decoded from
// the request. Hand off only to the host's own guarded prompt and OS store.
func newLocalProviderKeyPeerSession(grant *LocalProviderKeyAuthority,
	probe func(context.Context) (windowsProviderPeerObservation, error),
	handoff func(context.Context, *LocalProviderKeyAuthority, LocalProviderKeyAction) error) *localProviderKeyPeerSession {
	scope, ok := grant.Scope()
	if !ok || probe == nil || handoff == nil || !grant.state.enrolled.windowsPeer.allowed() {
		return nil
	}
	return &localProviderKeyPeerSession{state: &localProviderKeyPeerSessionState{
		authority: grant, scope: scope, expected: grant.state.enrolled.windowsPeer,
		probe: probe, handoff: handoff, now: time.Now,
	}}
}

func (s *localProviderKeyPeerSessionState) observe(ctx context.Context, intent localProviderPeerIntent) ([16]byte, bool) {
	if ctx == nil || ctx.Err() != nil || intent.provider == 0 || intent.provider != localProviderPeerRoute(s.scope.Provider) {
		return [16]byte{}, false
	}
	switch intent.action {
	case LocalProviderKeyAdd, LocalProviderKeyReplace, LocalProviderKeyRemove:
	default:
		return [16]byte{}, false
	}
	peer, err := s.probe(ctx)
	if err != nil || !peer.local || peer.host != s.expected || peer.client != s.expected {
		return [16]byte{}, false
	}
	epoch, release, err := s.authority.Acquire(ctx, s.scope, intent.action)
	if err != nil {
		return [16]byte{}, false
	}
	release()
	return epoch, ctx.Err() == nil
}

func (p *localProviderKeyPeerSession) begin(ctx context.Context, intent localProviderPeerIntent) ([32]byte, error) {
	if p == nil || p.state == nil || !p.state.mu.TryLock() {
		return [32]byte{}, ErrOperatorPermission
	}
	s := p.state
	defer s.mu.Unlock()
	if s.started {
		return [32]byte{}, ErrOperatorPermission
	}
	s.started = true // a second or out-of-order attempt must reconnect
	expires := s.now().Add(localProviderPeerChallengeWindow)
	epoch, ok := s.observe(ctx, intent)
	if !ok {
		return [32]byte{}, ErrOperatorPermission
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([32]byte{}) || ctx.Err() != nil || !s.now().Before(expires) {
		return [32]byte{}, ErrOperatorPermission
	}
	s.pending = localProviderPeerChallenge{nonce: nonce, epoch: epoch, expires: expires, intent: intent}
	return nonce, nil
}

func (p *localProviderKeyPeerSession) claim(ctx context.Context, intent localProviderPeerIntent, nonce [32]byte) error {
	if p == nil || p.state == nil || !p.state.mu.TryLock() {
		return ErrOperatorPermission
	}
	s := p.state
	deadline, allowed := func() (time.Time, bool) {
		defer s.mu.Unlock()
		return s.claimLocked(ctx, intent, nonce)
	}()
	if !allowed || ctx.Err() != nil || !s.now().Before(deadline) {
		return ErrOperatorPermission
	}

	// The registry and session locks are released. The host must recheck
	// the same opaque cap in its ordinary prompt/commit path. A claimed
	// nonce is neither consent to save nor proof of a store operation.
	if err := s.handoff(ctx, s.authority, intent.action); err != nil {
		return ErrOperatorPermission
	}
	return nil
}

func (s *localProviderKeyPeerSessionState) claimLocked(ctx context.Context, intent localProviderPeerIntent,
	nonce [32]byte) (time.Time, bool) {
	pending := s.pending
	s.pending = localProviderPeerChallenge{} // consume on every attempt
	s.started = true
	if pending.nonce == ([32]byte{}) || intent != pending.intent ||
		subtle.ConstantTimeCompare(nonce[:], pending.nonce[:]) != 1 || !s.now().Before(pending.expires) {
		return time.Time{}, false
	}
	epoch, ok := s.observe(ctx, intent)
	return pending.expires, ok && epoch == pending.epoch && s.now().Before(pending.expires)
}
