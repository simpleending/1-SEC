package core

import (
	"context"
	"crypto/rand"
	"slices"
	"sync"
)

// LocalProviderKeyScope describes one exact slot. These values are not
// authority by themselves and are never obtained from CLI arguments.
type LocalProviderKeyScope struct {
	Tenant, Instance, Operator, Purpose, Provider string
}

type LocalProviderKeyAction uint8

const (
	LocalProviderKeyInspect LocalProviderKeyAction = 1 << iota
	LocalProviderKeyAdd
	LocalProviderKeyReplace
	LocalProviderKeyRemove
	localProviderKeyAll = LocalProviderKeyInspect | LocalProviderKeyAdd | LocalProviderKeyReplace | LocalProviderKeyRemove
)

// Only the engine-owning package can provision this pilot scope after a
// trusted local enrollment. Existing cloud IDs, HTTP roles and operator
// records alone do not establish that enrollment.
type localProviderKeyEnrollment struct {
	scope       LocalProviderKeyScope
	actions     LocalProviderKeyAction
	windowsPeer windowsProviderKeyPeer // optional; absent means no Windows-local peer handoff
}

// LocalProviderKeyAuthority is an opaque, in-process capability. A zero
// value, a scope copied from it, and an OperatorInfo are not capabilities.
type LocalProviderKeyAuthority struct{ state *localProviderKeyAuthority }

type localProviderKeyAuthority struct {
	registry *OperatorRegistry
	lifetime context.Context
	enrolled localProviderKeyEnrollment

	credential string
	revision   uint64
	epoch      [16]byte

	mu      sync.RWMutex
	retired bool
}

// issueLocalProviderKeyAuthority is deliberately not wired to any request or
// command. Only a trusted engine owner may supply its pre-enrolled exact
// scope and authenticate a named operator using the live, already-open
// engine registry. Neither the operator token nor its hash is retained.
func (e *Engine) issueLocalProviderKeyAuthority(ctx context.Context, enrolled localProviderKeyEnrollment, token string) (*LocalProviderKeyAuthority, error) {
	if e == nil || e.ctx == nil || e.ctx.Err() != nil || e.Operators == nil || ctx == nil || ctx.Err() != nil ||
		enrolled.actions == 0 || enrolled.actions&^localProviderKeyAll != 0 || !validLocalProviderKeyScope(enrolled.scope) {
		return nil, ErrOperatorPermission
	}
	r := e.Operators
	actor, ok := r.Authenticate(token)
	if !ok || actor.ID != enrolled.scope.Operator {
		return nil, ErrOperatorPermission
	}
	var epoch [16]byte
	if _, err := rand.Read(epoch[:]); err != nil || epoch == ([16]byte{}) {
		return nil, ErrOperatorPermission
	}
	if !r.mu.TryRLock() {
		return nil, ErrOperatorPermission
	}
	defer r.mu.RUnlock()
	current, ok := r.localProviderKeyOperatorLocked(actor.ID, actor.CredentialID)
	if !ok || ctx.Err() != nil || e.ctx.Err() != nil {
		return nil, ErrOperatorPermission
	}
	return &LocalProviderKeyAuthority{state: &localProviderKeyAuthority{
		registry: r, lifetime: e.ctx, enrolled: enrolled, credential: actor.CredentialID,
		revision: current.localKeyRevision, epoch: epoch,
	}}, nil
}

func validLocalProviderKeyScope(s LocalProviderKeyScope) bool {
	switch s.Provider {
	case "openrouter", "deepseek", "gemini", "anthropic", "openai":
	default:
		return false
	}
	if s.Purpose != "triage" && s.Purpose != "deep_analysis" {
		return false
	}
	for i, id := range []string{s.Tenant, s.Instance, s.Operator} {
		if len(id) == 0 || len(id) > 128 || id == "." || id == ".." {
			return false
		}
		for _, c := range id {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '_' || c == '-' || c == '.' || c == ':' || i == 2 && c == '@') {
				return false
			}
		}
	}
	return true
}

func (r *OperatorRegistry) localProviderKeyOperatorLocked(id, credential string) (operatorRecord, bool) {
	current, ok := r.records[id]
	return current, ok && current.localKeyRevision != 0 && r.activeLocked(current, credential) &&
		slices.Contains(PermissionsForRole(current.Role), PermissionOperators)
}

// Scope returns a detached display/routing value only. A later acquisition
// can still refuse a scope that has become unavailable.
func (a *LocalProviderKeyAuthority) Scope() (LocalProviderKeyScope, bool) {
	if a == nil || a.state == nil {
		return LocalProviderKeyScope{}, false
	}
	return a.state.enrolled.scope, true
}

// Acquire fences one short local credential-store operation. The acquiring
// caller does the work itself and releases before interaction or any network
// I/O. Never reenter the registry while holding this lease.
func (a *LocalProviderKeyAuthority) Acquire(ctx context.Context, wanted LocalProviderKeyScope, action LocalProviderKeyAction) ([16]byte, func(), error) {
	deny := func() ([16]byte, func(), error) { return [16]byte{}, nil, ErrOperatorPermission }
	if a == nil || a.state == nil || ctx == nil || ctx.Err() != nil {
		return deny()
	}
	s := a.state
	switch action {
	case LocalProviderKeyInspect, LocalProviderKeyAdd, LocalProviderKeyReplace, LocalProviderKeyRemove:
	default:
		return deny()
	}
	if wanted != s.enrolled.scope || s.enrolled.actions&action == 0 || !s.mu.TryRLock() {
		return deny()
	}
	if s.retired || s.lifetime.Err() != nil || !s.registry.mu.TryRLock() {
		s.mu.RUnlock()
		return deny()
	}
	release := func() {
		s.registry.mu.RUnlock()
		s.mu.RUnlock()
	}
	current, ok := s.registry.localProviderKeyOperatorLocked(wanted.Operator, s.credential)
	if !ok || current.localKeyRevision != s.revision || ctx.Err() != nil || s.lifetime.Err() != nil {
		release()
		return deny()
	}
	return s.epoch, sync.OnceFunc(release), nil
}

// The owning engine can retire an enrollment without reopening its
// persistent registry. Copies of the capability share the revocation fence.
func (a *LocalProviderKeyAuthority) retireLocalProviderKeyAuthority() {
	if a != nil && a.state != nil {
		a.state.mu.Lock()
		a.state.retired = true
		a.state.mu.Unlock()
	}
}
