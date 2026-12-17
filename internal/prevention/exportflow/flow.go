// Package exportflow is an unregistered, loopback-only application adapter for
// checking outbound export and stream revocation. It is not a host actuator.
package exportflow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxScopes   = 64
	maxBytes    = 1 << 20
	maxLifetime = time.Minute
	dialTimeout = time.Second
)

var (
	ErrPolicy    = errors.New("export policy unavailable")
	ErrDenied    = errors.New("export not authorized")
	ErrUsed      = errors.New("export grant already used")
	ErrRevoked   = errors.New("export grant revoked")
	ErrClosed    = errors.New("export stream not open")
	ErrSize      = errors.New("protected byte allowance exceeded")
	ErrTransport = errors.New("export transport unavailable")
)

// ID contains only opaque random bytes, not caller-controlled display strings.
type ID [16]byte

func newID() (id ID) {
	_, _ = rand.Read(id[:])
	return
}

func (id ID) MarshalText() ([]byte, error) {
	return hex.AppendEncode(nil, id[:]), nil
}

type Mode uint8

const (
	ModeDryRun Mode = iota
	ModeLoopbackTrial
)

// Scope is supplied by the trusted local application, not client claims.
type Scope struct {
	IdentityID  ID
	ResourceID  ID
	Destination netip.AddrPort
}

type Target struct {
	InstanceID ID
	GrantID    ID
	Scope      Scope
}

type Gateway struct {
	instance ID
	mode     Mode
	allowed  map[Scope]struct{}
	dial     func(context.Context, netip.AddrPort) (net.Conn, error)
}

// New takes a snapshot of exact permitted tuples. Never merge claims from
// different rules, and do not use a hostname, proxy or shared source IP.
func New(mode Mode, allowed []Scope) (*Gateway, error) {
	if (mode != ModeDryRun && mode != ModeLoopbackTrial) || len(allowed) > maxScopes {
		return nil, ErrPolicy
	}
	g := &Gateway{instance: newID(), mode: mode, allowed: make(map[Scope]struct{}, len(allowed)), dial: dialLoopback}
	for _, s := range allowed {
		if !validScope(s) {
			return nil, ErrPolicy
		}
		g.allowed[s] = struct{}{}
	}
	return g, nil
}

func validScope(s Scope) bool {
	return s.IdentityID != (ID{}) && s.ResourceID != (ID{}) &&
		s.Destination.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) && s.Destination.Port() != 0
}

func dialLoopback(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{}
	return d.DialContext(ctx, "tcp4", dst.String())
}

// Flow is one grant for one controlled transport. A value copy still
// shares the original claim and revocation state.
type Flow struct{ *flowState }

type flowState struct {
	target   Target
	mode     Mode
	expires  time.Time
	expected int64
	dial     func(context.Context, netip.AddrPort) (net.Conn, error)

	mu      sync.Mutex
	opened  bool
	closed  bool
	revoked bool
	inDial  context.CancelFunc
	conn    net.Conn

	writeMu sync.Mutex
	written int64
}

// Issue is not an identity provider. The caller authenticates the user before
// choosing a tuple, and never exposes the returned object to a remote caller.
func (g *Gateway) Issue(s Scope, n int64, ttl time.Duration) (*Flow, error) {
	if g == nil || g.dial == nil {
		return nil, ErrPolicy
	}
	if _, ok := g.allowed[s]; !ok || n <= 0 || n > maxBytes || ttl <= 0 || ttl > maxLifetime {
		return nil, ErrDenied
	}
	return &Flow{flowState: &flowState{
		target: Target{InstanceID: g.instance, GrantID: newID(), Scope: s},
		mode:   g.mode, expires: time.Now().Add(ttl), expected: n, dial: g.dial,
	}}, nil
}

func (f *Flow) valid() bool { return f != nil && f.flowState != nil }

func (f *Flow) Target() Target {
	if !f.valid() {
		return Target{}
	}
	return f.target
}

// Open consumes one attempt before dialing. The caller never receives a raw
// connection that could bypass the next write check or replay a stopped grant.
func (f *Flow) Open(ctx context.Context, request Target) (Action, error) {
	if !f.valid() {
		return Action{}, ErrPolicy
	}
	start := time.Now()
	f.mu.Lock()
	switch {
	case request.InstanceID != f.target.InstanceID || request.GrantID != f.target.GrantID:
		f.mu.Unlock()
		return f.action(start, "target_mismatch", "not_run", proofNone), ErrDenied
	case request != f.target || f.dial == nil:
		f.mu.Unlock()
		return f.action(start, "denied", "not_run", proofBefore), ErrDenied
	case f.revoked:
		f.mu.Unlock()
		return f.action(start, "resume_refused", "not_run", proofNone), ErrRevoked
	case f.opened || f.closed:
		f.mu.Unlock()
		return f.action(start, "grant_used", "not_run", proofNone), ErrUsed
	case !f.expires.After(time.Now()):
		f.mu.Unlock()
		return f.action(start, "denied", "not_run", proofBefore), ErrDenied
	}
	openCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	f.opened, f.inDial = true, cancel
	f.mu.Unlock()

	c, err := f.dial(openCtx, f.target.Scope.Destination)
	if err == nil && c != nil {
		err = c.SetWriteDeadline(f.expires)
	}

	f.mu.Lock()
	f.inDial = nil
	revoked := f.revoked
	usable := err == nil && openCtx.Err() == nil && c != nil && !revoked &&
		!f.closed && f.expires.After(time.Now())
	if usable {
		f.conn = c
	}
	f.mu.Unlock()
	if usable {
		return f.action(start, "allowed", "not_run", proofDelivered), nil
	}
	if c != nil {
		_ = c.Close()
	}
	if revoked {
		return f.action(start, "resume_refused", "not_run", proofNone), ErrRevoked
	}
	return f.action(start, "unavailable", "not_run", proofUnknown), ErrTransport
}

// Write serializes chunks and checks the exact grant again. Closing a TCP
// connection cannot recall bytes already buffered by either peer.
func (f *Flow) Write(p []byte) (int, error) {
	if !f.valid() {
		return 0, ErrClosed
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	f.mu.Lock()
	c, revoked := f.conn, f.revoked
	open := c != nil && !f.closed && f.expires.After(time.Now())
	f.mu.Unlock()
	if revoked {
		return 0, ErrRevoked
	}
	if !open {
		return 0, ErrClosed
	}
	if int64(len(p)) > f.expected-f.written {
		return 0, ErrSize
	}
	n, err := c.Write(p)
	f.written += int64(n)
	if err != nil {
		return n, ErrTransport
	}
	return n, nil
}

// Interrupt consumes a trusted, exact local target. It never operates on a
// process, a network address alone, or any other connection.
func (f *Flow) Interrupt(request Target) Action {
	if !f.valid() {
		return Action{}
	}
	start := time.Now()
	f.mu.Lock()
	if request != f.target || f.dial == nil || !f.expires.After(time.Now()) {
		f.mu.Unlock()
		return f.action(start, "target_mismatch", "not_run", proofNone)
	}
	if f.closed || f.revoked {
		f.mu.Unlock()
		return f.action(start, "already_finished", "not_run", proofNone)
	}
	if f.mode == ModeDryRun {
		f.mu.Unlock()
		return f.action(start, "would_interrupt", "dry_run", proofNone)
	}

	f.revoked = true
	c, cancel := f.conn, f.inDial
	f.conn = nil
	f.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if c == nil {
		return f.action(start, "revoked", "executed", proofBefore)
	}
	if c.Close() != nil {
		return f.action(start, "revoked", "failed", proofCut)
	}
	return f.action(start, "revoked", "executed", proofCut)
}

func (f *Flow) Close() error {
	if !f.valid() {
		return nil
	}
	f.mu.Lock()
	f.closed = true
	c, cancel := f.conn, f.inDial
	f.conn = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if c != nil && c.Close() != nil {
		return ErrTransport
	}
	return nil
}
