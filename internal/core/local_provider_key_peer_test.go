package core

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type localKeyPeerFixture struct {
	engine *Engine
	scope  LocalProviderKeyScope
	intent localProviderPeerIntent
	grant  *LocalProviderKeyAuthority
	peer   windowsProviderPeerObservation
	err    error
	now    time.Time
	calls  atomic.Int32
	probes atomic.Int32
}

func localPeerFixture(t *testing.T) *localKeyPeerFixture {
	t.Helper()
	e, pin, token, _, stop := localKeyAuthorityFixture(t)
	t.Cleanup(stop)
	identity := windowsProviderKeyPeer{
		userSID: [32]byte{7}, logon: 0x200000001, session: 2, integrity: windowsProviderMediumIntegrity,
	}
	pin.windowsPeer = identity
	grant, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, token)
	if err != nil {
		t.Fatal("fixture failed to issue grounded operator scope")
	}
	f := &localKeyPeerFixture{engine: e, grant: grant,
		scope: pin.scope, intent: localProviderPeerIntent{
			provider: localProviderPeerRoute(pin.scope.Provider), action: LocalProviderKeyAdd,
		},
		peer: windowsProviderPeerObservation{host: identity, client: identity, local: true}, now: time.Unix(1766000000, 0),
	}
	return f
}

func (f *localKeyPeerFixture) session(t *testing.T) *localProviderKeyPeerSession {
	t.Helper()
	p := newLocalProviderKeyPeerSession(f.grant, func(context.Context) (windowsProviderPeerObservation, error) {
		f.probes.Add(1)
		return f.peer, f.err
	}, func(_ context.Context, grant *LocalProviderKeyAuthority, action LocalProviderKeyAction) error {
		if grant != f.grant || action != f.intent.action {
			return errors.New("incorrect internal handoff")
		}
		if !f.engine.Operators.mu.TryLock() {
			return errors.New("registry was held during host handoff")
		}
		f.engine.Operators.mu.Unlock()
		f.calls.Add(1)
		return nil
	})
	if p == nil {
		t.Fatal("fixture is not an explicitly enrolled peer")
	}
	p.state.now = func() time.Time { return f.now }
	return p
}

func beginLocalPeer(t *testing.T, p *localProviderKeyPeerSession, intent localProviderPeerIntent) [32]byte {
	t.Helper()
	nonce, err := p.begin(t.Context(), intent)
	if nonce == ([32]byte{}) || err != nil {
		t.Fatal("authorized synthetic peer failed to start")
	}
	return nonce
}

func TestLocalProviderKeyPeerHasNoDefaultOrUnpairedHandoff(t *testing.T) {
	e, pin, token, _, stop := localKeyAuthorityFixture(t)
	defer stop()
	grant, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, token) // no Windows peer in this enrollment
	if err != nil {
		t.Fatal("expected ordinary local authority, not a peer enrollment")
	}
	probe := func(context.Context) (windowsProviderPeerObservation, error) {
		t.Fatal("unenrolled peer invoked a host probe")
		return windowsProviderPeerObservation{}, nil
	}
	handoff := func(context.Context, *LocalProviderKeyAuthority, LocalProviderKeyAction) error {
		t.Fatal("unenrolled peer invoked a host prompt")
		return nil
	}
	known := localPeerFixture(t)
	for _, p := range []*localProviderKeyPeerSession{
		newLocalProviderKeyPeerSession(nil, probe, handoff),
		newLocalProviderKeyPeerSession(grant, probe, handoff),
		newLocalProviderKeyPeerSession(known.grant, nil, handoff),
		newLocalProviderKeyPeerSession(known.grant, probe, nil),
	} {
		if p != nil {
			t.Fatal("ordinary operator auth or an absent callback enabled the transport")
		}
		if nonce, err := p.begin(t.Context(), known.intent); nonce != ([32]byte{}) || err != ErrOperatorPermission {
			t.Fatal("missing enrollment issued a nonce")
		}
	}
}

func TestLocalProviderKeyPeerRefusesWrongKernelEvidenceAtBothPhases(t *testing.T) {
	for label, modify := range map[string]func(*localKeyPeerFixture){
		"other account":   func(f *localKeyPeerFixture) { f.peer.client.userSID[0]++ },
		"reused session":  func(f *localKeyPeerFixture) { f.peer.client.logon++ },
		"other session":   func(f *localKeyPeerFixture) { f.peer.client.session++ },
		"elevated client": func(f *localKeyPeerFixture) { f.peer.client.elevated = true },
		"other integrity": func(f *localKeyPeerFixture) { f.peer.client.integrity = 0x3000 },
		"wrong host":      func(f *localKeyPeerFixture) { f.peer.host.userSID[0]++ },
		"network peer":    func(f *localKeyPeerFixture) { f.peer.local = false },
		"no token proof":  func(f *localKeyPeerFixture) { f.err = errors.New("fictional opaque OS detail") },
	} {
		t.Run(label, func(t *testing.T) {
			f := localPeerFixture(t)
			p := f.session(t)
			nonce := beginLocalPeer(t, p, f.intent)
			modify(f)
			if err := p.claim(t.Context(), f.intent, nonce); err != ErrOperatorPermission {
				t.Fatal("changed native identity admitted a host handoff")
			}
			other := f.session(t)
			if got, err := other.begin(t.Context(), f.intent); got != ([32]byte{}) || err != ErrOperatorPermission ||
				f.calls.Load() != 0 {
				t.Fatal("wrong initial identity received a challenge or a host prompt")
			}
		})
	}
}

func TestLocalProviderKeyPeerRefusesChangedIntentAndCrossConnection(t *testing.T) {
	f := localPeerFixture(t)
	intent := f.intent
	a, b := f.session(t), f.session(t)
	proofA, proofB := beginLocalPeer(t, a, intent), beginLocalPeer(t, b, intent)
	if proofA == proofB {
		t.Fatal("independent connections share a token")
	}
	if err := b.claim(t.Context(), intent, proofA); err != ErrOperatorPermission {
		t.Fatal("same Windows account transferred a connection-bound proof")
	}
	if err := b.claim(t.Context(), intent, proofB); err != ErrOperatorPermission {
		t.Fatal("failed claim did not consume its single-use proof")
	}
	copied := *a
	wrong := intent
	wrong.provider = localProviderPeerRoute("openrouter")
	if err := copied.claim(t.Context(), wrong, proofA); err != ErrOperatorPermission ||
		a.claim(t.Context(), intent, proofA) != ErrOperatorPermission || f.calls.Load() != 0 {
		t.Fatal("wrong provider or copied handle led to a prompt")
	}
	newAction := f.session(t)
	challenge := beginLocalPeer(t, newAction, intent)
	wrong = intent
	wrong.action = LocalProviderKeyReplace
	if err := newAction.claim(t.Context(), wrong, challenge); err != ErrOperatorPermission || f.calls.Load() != 0 {
		t.Fatal("a different operation reused the challenge")
	}
	for _, action := range []LocalProviderKeyAction{0, LocalProviderKeyInspect, LocalProviderKeyRemove,
		LocalProviderKeyAdd | LocalProviderKeyReplace} {
		other := f.session(t)
		if nonce, err := other.begin(t.Context(), localProviderPeerIntent{intent.provider, action}); nonce != ([32]byte{}) || err != ErrOperatorPermission {
			t.Fatal("unapproved, non-mutation or combined action got a prompt permit")
		}
	}
}

func TestLocalProviderKeyPeerExpiryAndRevokedOperatorNeverHandoff(t *testing.T) {
	for _, kind := range []string{"expiration", "revocation", "engine retirement", "canceled context"} {
		t.Run(kind, func(t *testing.T) {
			f := localPeerFixture(t)
			p := f.session(t)
			nonce := beginLocalPeer(t, p, f.intent)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "expiration":
				f.now = f.now.Add(localProviderPeerChallengeWindow)
			case "revocation":
				r := f.engine.Operators
				r.mu.Lock()
				record := r.records[f.scope.Operator]
				at := time.Now()
				record.RevokedAt = &at
				r.setLocked(record)
				r.mu.Unlock()
			case "engine retirement":
				f.grant.retireLocalProviderKeyAuthority()
			case "canceled context":
				cancel()
			}
			if err := p.claim(ctx, f.intent, nonce); err != ErrOperatorPermission || f.calls.Load() != 0 {
				t.Fatal("expired proof, changed authority or canceled transport prompted")
			}
		})
	}
}

func TestLocalProviderKeyPeerSuccessfulHandoffExactlyOnce(t *testing.T) {
	f := localPeerFixture(t)
	p := f.session(t)
	nonce := beginLocalPeer(t, p, f.intent)
	if f.calls.Load() != 0 || f.probes.Load() != 1 {
		t.Fatal("a challenge alone performed host handoff")
	}
	var wg sync.WaitGroup
	outcomes := make(chan error, 8)
	before := make(chan struct{})
	for range cap(outcomes) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-before
			copyOf := *p
			outcomes <- copyOf.claim(t.Context(), f.intent, nonce)
		}()
	}
	close(before)
	wg.Wait()
	close(outcomes)
	admitted := 0
	for err := range outcomes {
		switch err {
		case nil:
			admitted++
		case ErrOperatorPermission:
		default:
			t.Fatal("an internal failure leaked over the handshake result")
		}
	}
	if admitted != 1 || f.calls.Load() != 1 || f.probes.Load() != 2 {
		t.Fatal("single connection-bound proof handed off more than once")
	}
}
