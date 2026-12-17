// Package dashboardauthority is a private protected parent for a single local
// dashboard pilot. It exposes no listener, argument parser, or secret export.
package dashboardauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type Permission uint8

const (
	FleetWrite Permission = iota + 1
	FleetRead
	ProviderStatusRead
)

const maxGrantEpoch uint64 = 1<<53 - 1

var (
	ErrDenied            = errors.New("protected dashboard authority not current")
	ErrCommitUnconfirmed = errors.New("protected receiver transaction unconfirmed")
)

type Scope struct {
	Tenant, Instance string
	Incarnation      [16]byte
}

type AccountClaim struct {
	Scope                      Scope
	Subject, Session, Revision [16]byte
	NamedOperator              string
	Permission                 Permission
	ExpiresAt                  time.Time
}

// SessionBroker is supplied by a protected host after actual account
// authentication, not by a browser, entitlement flag or request declaration.
// Its fenced callback is synchronous and at most once. The broker returns
// the marker result without a second decision after a side effect. It and
// its callers may not reenter the parent or native registry or do I/O while
// holding the fence. A future IPC adapter must establish current trust first.
type SessionBroker interface {
	Done() <-chan struct{}
	WithCurrent(context.Context, AccountClaim, func(AccountClaim) bool) bool
}

type Plan struct {
	Scope Scope
	Epoch uint64
	// Local approval is granted separately by the trusted native installer.
	LocalApproved bool
	LocalLoss     <-chan struct{}
	Writer        core.OperatorInfo
	Viewer        core.OperatorInfo
	// Separately verified Fleet write, Fleet read, and provider-status read.
	Claims    [3]AccountClaim
	ExpiresAt time.Time
	Now       func() time.Time
}

// Binding records process-local metadata for the engine adapters. A binding
// alone grants nothing and doesn't belong in browser state.
type Binding struct {
	Scope                Scope
	Permission           Permission
	NamedOperator        string
	ID                   [16]byte
	Epoch                uint64
	EnabledAt, ExpiresAt time.Time
}

// DatasetLocator names the writer's storage partition, not authority. Its
// Grant is the writer's grant label; never substitute a native read lease ID.
type DatasetLocator struct {
	Tenant, Instance, WriterGrant string
	Epoch                         uint64
}

// ReadDataset carries the authorized purpose alongside routing metadata.
// Do not serialize it into browser state or treat the locator as permission.
type ReadDataset struct {
	Dataset       DatasetLocator
	NamedOperator string
	Permission    Permission
}

// Parent is an opaque in-process capability. Copies share the same immutable grant
// identity and retirement lock. No constructor decodes them from a packet.
type Parent struct{ state *parentState }
type Lease struct {
	state *parentState
	index uint8
}
type ReceiverFence struct{ receiver *parentState }

type parentState struct {
	mu                      sync.Mutex
	retireSignal            sync.Once
	stopped, writerAttached bool
	readPipeClaimed         bool
	done                    chan struct{}
	local, account, engine  <-chan struct{}
	now                     func() time.Time
	broker                  SessionBroker
	registry                *core.OperatorRegistry
	engineOwner             *core.Engine
	pipeline                *core.AlertPipeline
	bindings                [3]Binding
	nativeExpires           [3]time.Time // registry-owned expiry; revising it rotates the credential
	claims                  [3]AccountClaim
	actor                   [3]core.OperatorInfo
	key                     ed25519.PrivateKey
	publicDER               []byte
	writerID, writerScope   string
}

func live(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

func validHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func safeNamed(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func localPermission(p Permission) core.Permission {
	if p == FleetWrite {
		return core.PermissionEngine
	}
	return core.PermissionRead
}

func digest(buf []byte) string {
	h := sha256.Sum256(buf)
	return hex.EncodeToString(h[:])
}

func (b Binding) GrantHex() string { return hex.EncodeToString(b.ID[:]) }

func (b Binding) FleetBinding() string {
	body, _ := json.Marshal([3]string{b.Scope.Tenant, b.Scope.Instance, b.GrantHex()})
	return digest(body)
}

func New(ctx context.Context, engine *core.Engine, p Plan, broker SessionBroker) (*Parent, error) {
	if ctx == nil || ctx.Err() != nil || engine == nil || engine.Context() == nil || engine.Operators == nil || engine.Pipeline == nil ||
		!p.LocalApproved || !live(p.LocalLoss) || broker == nil || p.Now == nil ||
		!validHex(p.Scope.Tenant) || !validHex(p.Scope.Instance) || p.Scope.Incarnation == ([16]byte{}) ||
		p.Epoch == 0 || p.Epoch > maxGrantEpoch {
		return nil, ErrDenied
	}
	at := p.Now().UTC()
	expires := p.ExpiresAt.UTC()
	peerDone := broker.Done()
	if at.Year() < 1970 || expires.Year() > 9999 || !expires.After(at) || expires.Sub(at) > 5*time.Minute ||
		!live(peerDone) || !live(engine.Context().Done()) {
		return nil, ErrDenied
	}
	s := &parentState{done: make(chan struct{}), local: p.LocalLoss, account: peerDone, engine: engine.Context().Done(),
		now: p.Now, broker: broker, registry: engine.Operators, engineOwner: engine, pipeline: engine.Pipeline, claims: p.Claims,
		actor: [3]core.OperatorInfo{p.Writer, p.Viewer, p.Viewer}}
	for i, claim := range s.claims {
		claim.ExpiresAt = claim.ExpiresAt.UTC()
		s.claims[i] = claim
		kind, actor := Permission(i+1), s.actor[i]
		if claim.Scope != p.Scope || claim.Permission != kind || !safeNamed(actor.ID) ||
			claim.NamedOperator != actor.ID || actor.CredentialID == "" || claim.Subject == ([16]byte{}) ||
			claim.Session == ([16]byte{}) || claim.Revision == ([16]byte{}) || claim.ExpiresAt.Before(expires) {
			return nil, ErrDenied
		}
		b := Binding{Scope: p.Scope, Permission: kind, NamedOperator: actor.ID, Epoch: p.Epoch, EnabledAt: at, ExpiresAt: expires}
		err := s.registry.WithPermission(actor, localPermission(kind), func(current core.OperatorInfo) error {
			s.nativeExpires[i] = current.ExpiresAt
			if expires.After(current.ExpiresAt) || !s.withBroker(ctx, b, claim, current.ExpiresAt, func() bool { return true }) {
				return ErrDenied
			}
			return nil
		})
		if err != nil {
			return nil, ErrDenied
		}
		if _, err := rand.Read(b.ID[:]); err != nil || b.ID == ([16]byte{}) {
			return nil, ErrDenied
		}
		for _, previous := range s.bindings[:i] {
			if previous.ID == b.ID {
				return nil, ErrDenied
			}
		}
		s.bindings[i] = b
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrDenied
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		clear(key)
		return nil, ErrDenied
	}
	at = s.now().UTC()
	for i, b := range s.bindings {
		if !s.bindingCurrent(ctx, b, s.nativeExpires[i], at) {
			clear(key)
			return nil, ErrDenied
		}
	}
	s.key, s.publicDER, s.writerID, s.writerScope = key, der, digest(der), s.bindings[0].FleetBinding()
	return &Parent{s}, nil
}

// The final admission mark samples the local cutoff, not just a broker's
// account result. An operation admitted before a concurrent loss may drain.
// Retire closes done before waiting on mu; observing it here orders entry.
func (s *parentState) bindingCurrent(ctx context.Context, b Binding, nativeExpires, at time.Time) bool {
	return !s.stopped && !at.Before(b.EnabledAt) && at.Before(b.ExpiresAt) &&
		time.Now().Before(nativeExpires) && live(s.local) && live(s.engine) && live(s.account) &&
		ctx.Err() == nil && live(s.done)
}

func (s *parentState) withBroker(ctx context.Context, b Binding, want AccountClaim, nativeExpires time.Time, op func() bool) bool {
	called, result := 0, false
	ok := s.broker.WithCurrent(ctx, want, func(actual AccountClaim) bool {
		called++
		actual.ExpiresAt = actual.ExpiresAt.UTC()
		if called != 1 || actual != want {
			return false
		}
		at := s.now().UTC()
		if !at.Before(actual.ExpiresAt) || !s.bindingCurrent(ctx, b, nativeExpires, at) {
			return false
		}
		result = op()
		return result
	})
	return ok && called == 1 && result
}

func (p *Parent) Lease(kind Permission) Lease {
	if p == nil || p.state == nil || kind < FleetWrite || kind > ProviderStatusRead {
		return Lease{}
	}
	return Lease{p.state, uint8(kind - 1)}
}

func (p *Parent) Receiver() ReceiverFence {
	if p == nil {
		return ReceiverFence{}
	}
	return ReceiverFence{p.state}
}

func (l Lease) Binding() Binding {
	if l.state == nil {
		return Binding{}
	}
	return l.state.bindings[l.index]
}

func (l Lease) Done() <-chan struct{} {
	if l.state == nil {
		return nil
	}
	return l.state.done
}

func (l Lease) Losses() (local, account, retired <-chan struct{}) {
	if l.state == nil {
		return nil, nil, nil
	}
	return l.state.local, l.state.account, l.state.done
}

// AttachWriter publishes one installable writer per protected parent.
// The trusted installation owner must provision one parent per fresh engine.
// Registration itself is local, bounded and non-reentrant.
func (l Lease) AttachWriter(ctx context.Context, attach func()) bool {
	return attach != nil && l.WithNative(ctx, FleetWrite, func(Binding) bool {
		if l.state.writerAttached {
			return false
		}
		attach()
		l.state.writerAttached = true
		return true
	})
}

func (l Lease) ActorMatches(actor core.OperatorInfo) bool {
	return l.state != nil && l.state.actor[l.index].ID == actor.ID &&
		l.state.actor[l.index].CredentialID == actor.CredentialID
}

func (l Lease) EngineMatches(e *core.Engine) bool {
	return l.state != nil && e != nil && e == l.state.engineOwner && e.Context() != nil &&
		e.Context().Done() == l.state.engine && e.Pipeline == l.state.pipeline && e.Operators == l.state.registry
}

func (l Lease) Clock() time.Time {
	if l.state == nil {
		return time.Time{}
	}
	return l.state.now().UTC()
}

// Guard provides the local commit/revoke fence and current account proof.
// Native consumers that take the registry lock themselves must always
// acquire it before this fence. Callbacks are bounded, trusted, and local.
func (l Lease) Guard(ctx context.Context, kind Permission, op func() bool) bool {
	if l.state == nil {
		return false
	}
	return l.guard(ctx, kind, l.state.nativeExpires[l.index], op)
}

func (l Lease) guard(ctx context.Context, kind Permission, nativeExpires time.Time, op func() bool) bool {
	if l.state == nil || l.Binding().Permission != kind || ctx == nil || ctx.Err() != nil || op == nil {
		return false
	}
	s, b := l.state, l.Binding()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bindingCurrent(ctx, b, nativeExpires, s.now().UTC()) {
		return false
	}
	return s.withBroker(ctx, b, s.claims[l.index], nativeExpires, op)
}

func (l Lease) WithNative(ctx context.Context, kind Permission, op func(Binding) bool) bool {
	if l.state == nil || op == nil || l.Binding().Permission != kind || ctx == nil || ctx.Err() != nil {
		return false
	}
	var result bool
	err := l.state.registry.WithPermission(l.state.actor[l.index], localPermission(kind), func(current core.OperatorInfo) error {
		result = l.guard(ctx, kind, current.ExpiresAt, func() bool { return op(l.Binding()) })
		return nil
	})
	return err == nil && result
}

// WithReadDataset resolves the selected storage location only within the
// exact independently authenticated read lease. FleetRead and
// ProviderStatusRead cannot satisfy one another, and neither confers writer
// rights. Consume the routing metadata inside the trusted server boundary;
// a later read still needs separate current authorization for its purpose.
func (l Lease) WithReadDataset(ctx context.Context, purpose Permission, resolve func(ReadDataset) bool) bool {
	if (purpose != FleetRead && purpose != ProviderStatusRead) || resolve == nil {
		return false
	}
	return l.WithNative(ctx, purpose, func(reader Binding) bool {
		writer := l.state.bindings[FleetWrite-1]
		if writer.Permission != FleetWrite || writer.Scope != reader.Scope || writer.Epoch != reader.Epoch ||
			writer.ID == ([16]byte{}) || writer.ID == reader.ID {
			return false
		}
		return resolve(ReadDataset{
			Dataset:       DatasetLocator{Tenant: writer.Scope.Tenant, Instance: writer.Scope.Instance, WriterGrant: writer.GrantHex(), Epoch: writer.Epoch},
			NamedOperator: reader.NamedOperator,
			Permission:    reader.Permission,
		})
	})
}

// Retire closes admission and local view visibility and retires the ephemeral writer.
// This orders operations only within this process; it is not a remote
// receiver transaction acknowledgement or recall of an in-flight request.
func (p *Parent) Retire() {
	if p == nil || p.state == nil {
		return
	}
	s := p.state
	s.retireSignal.Do(func() { close(s.done) }) // clear views before the fence drains
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		clear(s.key)
		s.key = nil
	}
}

// PublicWriter is only for the protected receiver directory. Return a fresh
// public key copy, never a private key reference or browser credential.
func (l Lease) PublicWriter(ctx context.Context) ([]byte, string, bool) {
	var public []byte
	var id string
	if !l.WithNative(ctx, FleetWrite, func(Binding) bool {
		public, id = bytes.Clone(l.state.publicDER), l.state.writerID
		return true
	}) {
		return nil, "", false
	}
	return public, id, true
}

// SignFleet is purpose-limited: only canonical request bytes of the enrolled
// local writer, exact grant/epoch, allowed loopback routes and fresh time.
func (l Lease) SignFleet(ctx context.Context, preimage []byte) ([]byte, bool) {
	if len(preimage) == 0 || len(preimage) > 512 {
		return nil, false
	}
	var sig []byte
	if !l.WithNative(ctx, FleetWrite, func(b Binding) bool {
		s := l.state
		if !validRequest(preimage, s.writerID, s.writerScope, b.Epoch, s.now().UTC().Unix()) {
			return false
		}
		sig = ed25519.Sign(s.key, preimage)
		return true
	}) {
		return nil, false
	}
	return sig, true
}

func validRequest(preimage []byte, writer, binding string, epoch uint64, now int64) bool {
	var arr []json.RawMessage
	if json.Unmarshal(preimage, &arr) != nil || len(arr) != 8 {
		return false
	}
	var domain, verb, path, w, b, body string
	var n uint64
	var second int64
	fields := []any{&domain, &verb, &path, &w, &b, &n, &second, &body}
	for i, v := range fields {
		if json.Unmarshal(arr[i], v) != nil {
			return false
		}
	}
	if domain != "1sec-local-fleet-request-v1" || verb != "POST" ||
		(path != "/local/v1/fleet/batches" && path != "/local/v1/fleet/receipt") ||
		w != writer || b != binding || n != epoch || second < now-30 || second > now+30 || !validHex(body) {
		return false
	}
	bodyBytes, _ := json.Marshal([]any{domain, verb, path, w, b, n, second, body})
	return bytes.Equal(preimage, bodyBytes)
}

// CommitBinding and CommitProof carry local transaction inputs, not a new wire format.
// This method gives a bounded trusted receiver a lock order relative to
// Parent.Retire, but the receiver must still actually commit its own store.
// A separate process needs its own combined epoch/commit transaction.
type CommitBinding struct {
	Scope              string
	Epoch, First, Last uint64
	Digest             string
}

type CommitProof struct {
	Target    CommitBinding
	Watermark uint64
}

func (r ReceiverFence) Commit(ctx context.Context, request CommitBinding, transact func(CommitBinding) (CommitProof, error)) (CommitProof, error) {
	l := Lease{state: r.receiver}
	if r.receiver == nil || transact == nil || request.Scope != l.Binding().FleetBinding() ||
		request.Epoch != l.Binding().Epoch || request.First == 0 || request.Last < request.First ||
		request.Last > maxGrantEpoch || !validHex(request.Digest) {
		return CommitProof{}, ErrDenied
	}
	var proof CommitProof
	var txErr error
	attempted := false
	if !l.WithNative(ctx, FleetWrite, func(_ Binding) bool {
		attempted = true
		proof, txErr = transact(request)
		return txErr == nil && proof.Target == request && proof.Watermark == request.Last
	}) {
		if attempted {
			return CommitProof{}, ErrCommitUnconfirmed
		}
		return CommitProof{}, ErrDenied
	}
	return proof, nil
}
